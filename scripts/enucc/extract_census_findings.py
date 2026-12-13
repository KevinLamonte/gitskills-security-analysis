#!/usr/bin/env python3
"""Read-only census evidence reconciliation and SARIF metadata extraction."""
import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import zipfile
from collections import Counter, defaultdict
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def norm(value):
    return '' if value is None else str(value)


FIELDS = ('entry_sha', 'reuse_group', 'repositories', 'source_rowid', 'entry_name')
OUTCOME = FIELDS + ('alerts', 'status')
STATUSES = {'flagged', 'no_mapped_alert', 'unresolved', 'flagged_context_unresolved'}


def row_tuple(row, fields):
    return tuple(norm(row[k]) for k in fields)


def write_csv(path, header, rows):
    with path.open('w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, default=Path('/mnt/scratch/users') / os.environ['USER'] / 'gitskills')
    p.add_argument('--through', type=int, required=True, help='Last context ID of a completed contiguous snapshot')
    p.add_argument('--output', type=Path, required=True, help='New output directory; must not exist')
    a = p.parse_args()
    root, out = a.root.resolve(), a.output.resolve()
    require(a.through > 0, 'Invalid end context')
    require(not out.is_relative_to(root / 'codeql_census') and not out.is_relative_to(root / 'codeql_pilot_v2'), 'Output must be outside raw evidence')
    out.mkdir(parents=True, exist_ok=False)
    validation = {'status': 'incomplete', 'through': a.through, 'script_sha256': sha(Path(__file__)), 'batches': []}
    where = 'initialisation'
    try:
        plan = root / 'codeql_plan.sqlite'
        plan_hash = sha(plan)
        validation['plan_sha256'] = plan_hash
        with sqlite3.connect(plan.as_uri() + '?mode=ro', uri=True) as db:
            planned = db.execute('SELECT count(*) FROM targets').fetchone()[0]
            assigned = db.execute('SELECT count(*) FROM targets WHERE group_id IS NOT NULL').fetchone()[0]
            contexts = {g: (r, a) for g, r, a in db.execute('SELECT id,repository,artifact_path FROM contexts WHERE id<=?', (a.through,))}
            targets = defaultdict(set)
            for row in db.execute('SELECT group_id,entry_sha,reuse_group,repositories,source_rowid,entry_name FROM targets WHERE group_id BETWEEN 1 AND ?', (a.through,)):
                targets[row[0]].add(tuple(map(norm, row[1:])))
            names = defaultdict(set)
            for g, name in db.execute('SELECT group_id,entry_name FROM files WHERE group_id BETWEEN 1 AND ?', (a.through,)):
                names[g].add(name)
        require(set(contexts) == set(range(1, a.through + 1)), 'Requested context range not present in plan')
        validation.update(planned_targets=planned, targets_with_context=assigned, targets_without_context=planned-assigned)
        sources = [root/'codeql_pilot_v2/summary.json'] + sorted((root/'codeql_census').glob('batch_*/summary.json'))
        batches = []
        for path in sources:
            s = read_json(path)
            first, last = s['context_range']
            if first <= a.through:
                require(last <= a.through, 'End context cuts through a batch')
                batches.append((first, last, path, s))
        batches.sort(key=lambda b: b[0])
        next_id = 1
        for first, last, path, s in batches:
            require(first == next_id and last >= first, f'Gap or overlap at {path}')
            next_id = last + 1
        require(next_id == a.through + 1, 'Snapshot does not cover requested range')
        config = None
        totals, context_states, mapping_counts = Counter(), Counter(), Counter()
        denominators = Counter()
        seen = set()
        stats = {kind: defaultdict(lambda: [0, set()]) for kind in ('rule', 'cwe', 'severity', 'reuse_cwe')}
        raw_count = unrecorded = missing_metadata = missing_cwe = missing_severity = 0
        expected_target_alerts = 0
        header = ['group_id','repository','artifact_path','context_state','mapping','file','entry_sha','reuse_group','repositories','source_rowid','target_status','run','result','rule_id','rule_name','line','column','security_tag','cwe_ids','security_severity','precision','message','raw_uri']
        with (out/'census_findings.csv').open('w', newline='', encoding='utf-8') as handle:
            writer = csv.writer(handle)
            writer.writerow(header)
            for first, last, path, s in batches:
                where = str(path)
                folder = path.parent
                e = read_json(folder/'experiment.json')
                require(e['plan_sha256'] == plan_hash, 'Analysis plan hash mismatch')
                require(e['start'] == first and e['count'] == last-first+1 == s['contexts'], 'Batch range mismatch')
                current = {k:v for k,v in e.items() if k not in ('start','count')}
                if config is None:
                    config = current
                    validation['configuration'] = config
                require(current == config, 'Experiment configuration mismatch')
                target_csv = folder/'target_summary.csv'
                digest = sha(target_csv)
                require(digest == s['target_summary_sha256'], 'Target CSV checksum mismatch')
                with target_csv.open(newline='', encoding='utf-8') as f:
                    rows = list(csv.DictReader(f))
                batch_rows = Counter(row_tuple(r, OUTCOME) for r in rows)
                require(len(rows)==s['targets'] and Counter(r['status'] for r in rows)==Counter(s['target_status']), 'Batch outcome mismatch')
                require(set(r['status'] for r in rows)<=STATUSES, 'Unknown target status')
                require(len(batch_rows)==len(rows), 'Duplicate target record')
                actual_rows, batch_states = Counter(), Counter()
                batch_files = batch_verified = batch_alerts = 0
                for gid in range(first,last+1):
                    where = str(folder/f'group_{gid:07d}.zip')
                    with zipfile.ZipFile(where) as z:
                        g = json.loads(z.read('summary.json'))
                        require(g['group_id']==gid and (g['repository'],g['artifact_path'])==contexts[gid], 'Context identity mismatch')
                        state = g['state']
                        batch_states[state]+=1
                        gt = g['targets']; findings = g['findings']
                        require(len(gt)==len(targets[gid]) and {row_tuple(t,FIELDS) for t in gt}==targets[gid], 'Context targets differ from plan')
                        require(g['alerts']==len(findings), 'Context alert count mismatch')
                        counts = Counter(f['file'] for f in findings if f['file'] is not None)
                        by_name = defaultdict(list)
                        for t in gt:
                            h=t['entry_sha']; status=t['status']; n=int(t['alerts'])
                            require(h not in seen, 'Duplicate target hash'); seen.add(h)
                            require(n==counts[t['entry_name']], 'Target alert mapping count mismatch')
                            wanted = ('flagged' if n else 'no_mapped_alert') if state=='resolved' else ('flagged_context_unresolved' if n else 'unresolved')
                            require(status==wanted, 'Target status does not match context')
                            by_name[t['entry_name']].append(t)
                            actual_rows[row_tuple(t,OUTCOME)]+=1
                            totals[status]+=1
                            if state=='resolved': denominators[t['reuse_group']]+=1
                            expected_target_alerts+=n
                        require(all(len(v)==1 for v in by_name.values()), 'Ambiguous target path')
                        batch_files+=g['expected_files']; batch_verified+=g['verified_files']; batch_alerts+=len(findings)
                        # No SARIF is legitimate for some failed contexts, not resolved ones.
                        if 'results.sarif' not in z.namelist():
                            require(not findings and state!='resolved', 'Missing SARIF for recorded findings or resolved context')
                            mapping_counts['contexts_without_sarif']+=1
                            continue
                        try:
                            doc=json.loads(z.read('results.sarif').decode('utf-8-sig'))
                            runs=doc['runs']
                        except (ValueError,KeyError,TypeError):
                            require(not findings and state!='resolved','Unreadable SARIF with recorded findings or resolved context')
                            mapping_counts['contexts_with_unreadable_sarif']+=1
                            continue
                        raw={(ri,ai):r for ri,run in enumerate(runs) for ai,r in enumerate(run.get('results',[]))}
                        raw_count+=len(raw)
                        ids=[(f['run'],f['result']) for f in findings]
                        require(len(ids)==len(set(ids)) and set(ids)<=raw.keys(), 'Invalid or repeated SARIF index')
                        extras=len(raw)-len(ids)
                        require(state!='resolved' or extras==0, 'Unrecorded results in resolved context')
                        unrecorded+=extras
                        for f in findings:
                            ri,ai=f['run'],f['result']; r=raw[(ri,ai)]; run=runs[ri]
                            loc=(r.get('locations') or [{}])[0].get('physicalLocation',{})
                            reg=loc.get('region',{}); rid=r.get('ruleId')
                            require(rid==f['rule'] and reg.get('startLine')==f['line'], 'SARIF rule/line differs from scanner mapping')
                            file=f['file']; t=None
                            if file is None: mapping='unmapped'
                            elif file in by_name: mapping='target'; t=by_name[file][0]
                            else:
                                require(file in names[gid], 'Mapped supporting file not in plan')
                                mapping='supporting'
                            mapping_counts[mapping]+=1
                            rules=run.get('tool',{}).get('driver',{}).get('rules',[])
                            # Use the same run, not a global rule index.
                            idx=r.get('ruleIndex'); rule=None
                            if isinstance(idx,int) and 0<=idx<len(rules) and rules[idx].get('id')==rid:
                                rule=rules[idx]
                            else:
                                matches=[q for q in rules if q.get('id')==rid]
                                if len(matches)==1: rule=matches[0]
                            if rule is None: missing_metadata+=1
                            rule=rule or {}; props=rule.get('properties',{}); tags=props.get('tags',[]) or []
                            cwes=sorted({f'CWE-{int(m.group(1)):03d}' for tag in tags if isinstance(tag,str) for m in [re.fullmatch(r'external/cwe/cwe-(\d+)',tag,re.I)] if m})
                            sev=norm(props.get('security-severity')); precision=norm(props.get('precision'))
                            security='yes' if 'security' in tags else ('no' if tags else 'unknown')
                            if not cwes: missing_cwe+=1
                            if not sev: missing_severity+=1
                            writer.writerow([gid,g['repository'],g['artifact_path'],state,mapping,norm(file),*[norm(t[k]) if t else '' for k in ('entry_sha','reuse_group','repositories','source_rowid','status')],ri,ai,norm(rid),rule.get('shortDescription',{}).get('text',''),norm(f['line']),norm(reg.get('startColumn')),security,';'.join(cwes),sev,precision,r.get('message',{}).get('text',''),loc.get('artifactLocation',{}).get('uri','')])
                            # Primary category statistics: resolved selected targets only;
                            # all other evidence remains in census_findings.csv.
                            if t and state=='resolved':
                                h=t['entry_sha']; group=t['reuse_group']
                                for kind, keys in [('rule',[rid or 'UNSPECIFIED']),('cwe',cwes or ['UNSPECIFIED']),('severity',[sev or 'UNSPECIFIED']),('reuse_cwe',[(group,c) for c in cwes or ['UNSPECIFIED']])]:
                                    for key in keys:
                                        item=stats[kind][key]; item[0]+=1; item[1].add(h)
                where=str(path)
                require(actual_rows==batch_rows,'Archive outcomes differ from batch CSV')
                require(batch_states==Counter(s['context_status']),'Batch context statuses differ')
                require((batch_files,batch_verified,batch_alerts)==(s['file_occurrences'],s['verified_file_occurrences'],s['all_mapped_and_unmapped_alerts']),'Batch file/alert totals differ')
                context_states.update(batch_states)
                validation['batches'].append({'path':str(folder),'start':first,'end':last,'target_csv_sha256':digest,'summary_sha256':sha(path),'experiment_sha256':sha(folder/'experiment.json')})
                if len(validation['batches'])%10==0: print(f"Validated {len(validation['batches'])}/{len(batches)} batches; through {last}",flush=True)
        where='global reconciliation'
        require(mapping_counts['target']==expected_target_alerts,'Global target alert count mismatch')
        require(len(seen)==sum(len(v) for v in targets.values()),'Global planned target count mismatch')
        require(raw_count==sum(mapping_counts[k] for k in ('target','supporting','unmapped'))+unrecorded,'Raw SARIF count mismatch')
        require(sha(plan)==plan_hash,'Plan changed during extraction')
        den=sum(denominators.values())
        for kind, entries in stats.items():
            rows=[]
            for key,(count,hashes) in sorted(entries.items(),key=lambda kv:(-len(kv[1][1]),str(kv[0]))):
                d=denominators[key[0]] if kind=='reuse_cwe' else den
                rows.append([*(key if isinstance(key,tuple) else (key,)),count,len(hashes),d,round(100*len(hashes)/d,8) if d else ''])
            write_csv(out/f'{kind}_summary.csv',(['reuse_group','cwe'] if kind=='reuse_cwe' else [kind])+['alert_category_assignments','unique_affected_targets','resolved_targets_denominator','target_prevalence_percent'],rows)
        validation.update(status='passed',contexts=dict(context_states),target_outcomes=dict(totals),resolved_denominators_by_group=dict(denominators),raw_sarif_results=raw_count,unrecorded_sarif_results_in_unresolved_contexts=unrecorded,mapping_counts=dict(mapping_counts),recorded_findings_missing_rule_metadata=missing_metadata,recorded_findings_missing_cwe=missing_cwe,recorded_findings_missing_severity=missing_severity,category_scope='All recorded mapped findings on resolved selected targets, not filtered by rule security tag. Multi-CWE results contribute once to each associated category; category totals are not additive.')
        print(json.dumps({k:v for k,v in validation.items() if k not in ('batches','configuration')},indent=2),flush=True)
        for kind in ('cwe','rule'):
            print(f'\nTop {kind} categories by unique affected targets:')
            for k,(n,hs) in sorted(stats[kind].items(),key=lambda kv:-len(kv[1][1]))[:15]: print(k,len(hs),n)
    except Exception as exc:
        validation.update(status='failed',location=where,error=str(exc))
        print(f'VALIDATION FAILED at {where}: {exc}',flush=True)
        raise
    finally:
        (out/'findings_validation.json').write_text(json.dumps(validation,indent=2),encoding='utf-8')


if __name__=='__main__':
    main()
