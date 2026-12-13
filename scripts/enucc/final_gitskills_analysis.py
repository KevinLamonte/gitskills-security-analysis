#!/usr/bin/env python3
"""Final GitSkills census analysis; preserves the original scan evidence.
Adapted from the validated snapshot scripts. No dataset source is executed.
"""
import argparse
import difflib
import io
import random
import subprocess
import sys
import tokenize
from functools import lru_cache
from collections import defaultdict
import csv
import hashlib
import json
import os
import sqlite3
from collections import Counter
from pathlib import Path, PurePosixPath

import numpy as np
import pandas as pd
import scipy
import statsmodels
import statsmodels.api as sm
import statsmodels.formula.api as smf

THROUGH = 103485
PLAN_HASH = "1371dd4e9170b2cd1c2b7576866e151c027757cd94962a04d626613d2d1be7d3"
EXTRACTOR_HASH = "cb765eed29e82a3cb71c7e4864b409605f8f01d6b80f54674a4c1f304a44ca8c"
EXPECTED = Counter(flagged=8742, no_mapped_alert=301535,
                   unresolved=7032, flagged_context_unresolved=76)
GROUP_COUNTS = {'A': (287392, 8014), 'B': (20707, 633),
                'C': (2103, 95), 'D': (75, 0)}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def load_snapshot(root, cwe):
    plan = root / 'codeql_plan.sqlite'
    digest = sha(plan)
    validated = read_json(cwe / 'findings_validation.json')
    require(digest == PLAN_HASH, 'Unexpected final analysis plan hash')
    require(validated['status'] == 'passed' and validated['through'] == THROUGH,
            'Expected validated fixed snapshot')
    require(validated['plan_sha256'] == digest, 'Plan checksum mismatch')
    require(Counter(validated['target_outcomes']) == EXPECTED, 'Snapshot differs')
    require((validated['planned_targets'], validated['targets_with_context'], validated['targets_without_context']) == (318388, 317385, 1003), 'Population mismatch')
    require(len(validated['batches']) == 208, 'Batch count mismatch')
    require(Counter(validated['contexts']) == Counter(resolved=101925, diagnostic_unresolved=1291, source_unresolved=268, scanner_unresolved=1), 'Context outcomes mismatch')
    with sqlite3.connect(plan.resolve().as_uri() + '?mode=ro', uri=True) as db:
        rows = db.execute('''SELECT t.entry_sha,t.reuse_group,t.repositories,
            t.source_rowid,t.entry_name,t.entry_size,t.group_id,c.repository
            FROM targets t JOIN contexts c ON c.id=t.group_id
            WHERE t.group_id BETWEEN 1 AND ?''', (THROUGH,))
        planned = {r[0]: r[1:] for r in rows}
    require(len(planned) == sum(EXPECTED.values()), 'Plan target count mismatch')
    paths = [root/'codeql_pilot_v2/summary.json'] + list((root/'codeql_census').glob('batch_*/summary.json'))
    batches = []
    for path in paths:
        s = read_json(path)
        first, last = s['context_range']
        if first <= THROUGH:
            require(last <= THROUGH, 'Snapshot boundary cuts batch')
            batches.append((first, last, path, s))
    seen, totals, records, provenance = set(), Counter(), [], []
    next_id = 1
    config = validated['configuration']
    for first, last, path, s in sorted(batches):
        require(first == next_id and last >= first, 'Gap/overlap in context ranges')
        next_id = last + 1
        e = read_json(path.parent/'experiment.json')
        require(e['start'] == first and e['count'] == last-first+1 == s['contexts'], 'Batch range mismatch')
        require({k:v for k,v in e.items() if k not in ('start','count')} == config, 'Configuration mismatch')
        target_csv = path.parent/'target_summary.csv'
        checksum = sha(target_csv)
        require(checksum == s['target_summary_sha256'], 'CSV checksum mismatch')
        batch_counts = Counter()
        with target_csv.open(newline='', encoding='utf-8') as f:
            for r in csv.DictReader(f):
                h, status = r['entry_sha'], r['status']
                require(h not in seen and h in planned, 'Duplicate or unexpected target')
                seen.add(h)
                group, repos, rid, name, size, gid, repository = planned[h]
                require(tuple('' if x is None else str(x) for x in (group,repos,rid,name)) == (r['reuse_group'],r['repositories'],r['source_rowid'],r['entry_name']) and first <= gid <= last, 'Target metadata mismatch')
                require(group in GROUP_COUNTS and status in EXPECTED, 'Unexpected group/status')
                require((int(r['alerts']) > 0) == (status in ('flagged','flagged_context_unresolved')), 'Alert/status mismatch')
                batch_counts[status] += 1
                if status in ('flagged','no_mapped_alert'):
                    require(size is not None and size >= 0 and repository, 'Missing size or repository')
                    records.append((h, group, int(size), gid, repository, int(status=='flagged')))
        require(batch_counts == Counter(s['target_status']) and sum(batch_counts.values()) == s['targets'], 'Batch count mismatch')
        totals.update(batch_counts)
        provenance.append({'start':first,'end':last,'target_csv_sha256':checksum})
    require(next_id == THROUGH+1 and seen == set(planned) and totals == EXPECTED, 'Coverage or outcomes mismatch')
    df = pd.DataFrame(records, columns=['entry_sha','reuse_group','size_bytes','context_id','repository','flagged'])
    for group,(n,k) in GROUP_COUNTS.items():
        d = df[df.reuse_group==group]
        require(len(d)==n and d.flagged.sum()==k, 'Reuse group counts mismatch')
    return df, {'plan_sha256':digest, 'batches':provenance, 'outcomes':dict(totals), 'configuration':config}


def fit_models(df):
    # The same analysis rows are used in each model. D has no positive outcomes.
    d = df[df.reuse_group.isin(['A','B','C'])].copy()
    d['log2_size'] = np.log2(d.size_bytes + 1.0)
    d['reuse_group'] = pd.Categorical(d.reuse_group, categories=['A','B','C'])
    groups = pd.factorize(d.repository)[0]
    term = 'C(reuse_group, Treatment(reference="A"))'
    formulas = {'M1_unadjusted':f'flagged ~ {term}',
                'M2_log_size':f'flagged ~ {term} + log2_size',
                'M3_spline_size':f'flagged ~ {term} + bs(log2_size, df=4, degree=3)'}
    results, diagnostics = [], []
    for label, formula in formulas.items():
        print('Fitting', label, flush=True)
        fit = smf.glm(formula, data=d, family=sm.families.Binomial()).fit(
            cov_type='cluster', cov_kwds={'groups':groups,'use_correction':True})
        require(fit.converged and int(fit.nobs)==len(d), 'Model failed convergence or changed sample')
        require(np.isfinite(fit.params).all() and np.isfinite(fit.bse).all(), 'Nonfinite model results')
        ci = fit.conf_int()
        for name in fit.params.index:
            if name.startswith(term) or name == 'log2_size':
                results.append({'model':label,'term':name,'odds_ratio':float(np.exp(fit.params[name])),
                                'ci_lower':float(np.exp(ci.loc[name,0])), 'ci_upper':float(np.exp(ci.loc[name,1])),
                                'p_value':float(fit.pvalues[name]), 'coefficient':float(fit.params[name]),
                                'cluster_se':float(fit.bse[name])})
        diagnostics.append({'model':label,'formula':formula,'n':int(fit.nobs),'positive':int(d.flagged.sum()),
                            'repository_clusters':int(d.repository.nunique()), 'context_clusters':int(d.context_id.nunique()),
                            'converged':bool(fit.converged),'aic':float(fit.aic),'log_likelihood':float(fit.llf)})
    return pd.DataFrame(results), diagnostics


def run_models(root, cwe, out):
    require(not out.exists(), 'Choose a new output directory')
    df, audit=load_snapshot(root, cwe)
    print('SNAPSHOT VALIDATED:',len(df),'resolved targets',flush=True)
    summary=df.groupby('reuse_group').agg(targets=('flagged','size'),flagged=('flagged','sum'),median_bytes=('size_bytes','median'),repositories=('repository','nunique'))
    summary['rate_percent']=100*summary.flagged/summary.targets
    print(summary.to_string(),flush=True)
    results, diagnostics=fit_models(df)
    out.mkdir(parents=True,exist_ok=False)
    df.to_csv(out/'resolved_targets.csv',index=False)
    summary.to_csv(out/'descriptive.csv')
    results.to_csv(out/'odds_ratios.csv',index=False)
    audit.update({'status':'passed','through':THROUGH,'script_sha256':sha(Path(__file__)),
                  'models':diagnostics,'versions':{'pandas':pd.__version__,'numpy':np.__version__,'scipy':scipy.__version__,'statsmodels':statsmodels.__version__},
                  'excluded_from_models':{'unresolved_context_targets':7108,'group_D_resolved_targets':75},
                  'note':'Exploratory conditional association in resolved A-C targets; repository-clustered covariance does not remove confounding or all cross-repository dependence. No vulnerability ground truth.'})
    audit['outputs_sha256']={f.name:sha(f) for f in out.glob('*.csv')}
    (out/'model_audit.json').write_text(json.dumps(audit,indent=2),encoding='utf-8')
    print('\nODDS RATIOS (repository-clustered 95% confidence intervals)')
    print(results.to_string(index=False,float_format=lambda x:f'{x:.6g}'))
    print('\nMODEL DIAGNOSTICS')
    print(pd.DataFrame(diagnostics).to_string(index=False))
    print('\nSaved:',out)
    return df


SEED = 49
MAX_BYTES = 262144
MIN_TOKENS = 50
MAX_TOKENS = 50000
MIN_RATIO = .7
THRESHOLD = .8


def blob(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest()


def tokens(data):
    out = []
    for t in tokenize.tokenize(io.BytesIO(data).readline):
        if t.type in (tokenize.ENCODING, tokenize.COMMENT, tokenize.NL, tokenize.ENDMARKER):
            continue
        if t.type == tokenize.ERRORTOKEN:
            raise ValueError('Error token')
        out.append((t.type, '' if t.type in (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT) else t.string))
        if len(out) > MAX_TOKENS:
            raise ValueError('Token limit exceeded')
    return out


def shingles(ts):
    # Hash each token sequence into a stable digest; retain repeated shingle counts.
    return Counter(hashlib.blake2b(repr(tuple(ts[i:i+5])).encode('utf-8'), digest_size=16).digest()
                   for i in range(len(ts)-4))


def similarity(a,b):
    return sum((a & b).values()) / sum((a | b).values())


def write_csv(path, fields, rows):
    with path.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader(); w.writerows(rows)



def run_clones(root, model, cwe, out, security_audit, seeds_per_outcome, candidates_per_seed):
    require(not out.exists(), 'Output directory already exists')
    require(0 < seeds_per_outcome <= 1000 and 0 < candidates_per_seed <= 100,'Invalid pilot bounds')
    audit=json.loads((model/'model_audit.json').read_text()); va=json.loads((cwe/'findings_validation.json').read_text())
    require(audit['status']==va['status']=='passed' and audit['through']==va['through']==THROUGH,'Invalid snapshot')
    planhash=sha(root/'codeql_plan.sqlite')
    require(audit['plan_sha256']==va['plan_sha256']==planhash,'Plan mismatch')
    require(audit['configuration']==va['configuration'],'Configuration mismatch')
    target_path=model/'resolved_targets.csv'; findings_path=cwe/'census_findings.csv'
    targethash=sha(target_path); findinghash=sha(findings_path)
    require(targethash==audit['outputs_sha256']['resolved_targets.csv'],'Resolved targets CSV mismatch')
    require(findinghash == security_audit['findings_sha256'], 'Findings CSV mismatch')
    rows={}
    with target_path.open(newline='',encoding='utf-8') as f:
        for r in csv.DictReader(f):
            h=r['entry_sha']; require(h not in rows,'Duplicate target')
            require(r['flagged'] in ('0','1'),'Unexpected outcome')
            rows[h]={'flagged':int(r['flagged']),'size':int(r['size_bytes']),'repo':r['repository'],'gid':int(r['context_id']),'group':r['reuse_group']}
    require(len(rows)==310277 and sum(x['flagged'] for x in rows.values())==8742,'Unexpected snapshot population')
    require(Counter((r['group'],r['flagged']) for r in rows.values())==Counter({(g,flag): (k if flag else n-k) for g,(n,k) in GROUP_COUNTS.items() for flag in (0,1) if (k if flag else n-k)}),'Unexpected group counts')
    rules=defaultdict(Counter); seen=set()
    with findings_path.open(newline='',encoding='utf-8') as f:
        for r in csv.DictReader(f):
            if r['mapping']!='target' or r['context_state']!='resolved': continue
            h=r['entry_sha']; require(r['security_tag']=='yes' and h in rows and rows[h]['flagged']==1,'Invalid finding')
            require(int(r['group_id'])==rows[h]['gid'] and r['repository']==rows[h]['repo'] and r['target_status']=='flagged','Finding metadata mismatch')
            key=(r['group_id'],r['run'],r['result']); require(key not in seen,'Duplicate finding'); seen.add(key)
            require(bool(r['rule_id']),'Missing rule ID'); rules[h][r['rule_id']]+=1
    require(len(seen)==security_audit['resolved_mapped_security_alerts'] and set(rules)=={h for h,r in rows.items() if r['flagged']},'Alert reconciliation failed')
    # Plan is the authority for representative location. Read only.
    with sqlite3.connect((root/'codeql_plan.sqlite').resolve().as_uri()+'?mode=ro',uri=True) as db:
        matched=set()
        for h,name,size,gid,rid,group,repo,artifact in db.execute('''SELECT t.entry_sha,t.entry_name,t.entry_size,t.group_id,t.source_rowid,t.reuse_group,c.repository,c.artifact_path FROM targets t JOIN contexts c ON t.group_id=c.id WHERE t.group_id BETWEEN 1 AND ?''',(THROUGH,)):
            if h not in rows: continue
            r=rows[h]; require((size,gid,group,repo)==(r['size'],r['gid'],r['group'],r['repo']),'Plan metadata mismatch')
            r.update(name=name,rid=rid,artifact=artifact); matched.add(h)
    require(matched==set(rows),'Targets missing from plan')
    eligible={h:r for h,r in rows.items() if 0 < r['size'] <= MAX_BYTES and r['name'] and r['name'].lower().endswith('.py')}
    blocks=defaultdict(list)
    for h,r in eligible.items(): blocks[PurePosixPath(r['name']).name.casefold()].append(h)
    rng=random.Random(SEED); seeds=[]
    for flag in (0,1):
        pool=sorted(h for h,r in eligible.items() if r['flagged']==flag)
        require(len(pool)>=seeds_per_outcome,'Not enough seeds')
        seeds.extend(rng.sample(pool,seeds_per_outcome))
    seed_records=[]; pair_sources=defaultdict(list)
    for h in seeds:
        r=eligible[h]; name=PurePosixPath(r['name']).name.casefold(); possible=[]
        for k in blocks[name]:
            other=eligible[k]
            if k==h or other['repo']==r['repo']: continue
            if min(r['size'],other['size'])/max(r['size'],other['size']) < MIN_RATIO: continue
            possible.append(k)
        possible.sort(key=lambda k:(abs(eligible[k]['size']-r['size']),k))
        chosen=possible[:candidates_per_seed]
        for k in chosen: pair_sources[tuple(sorted((h,k)))].append(h)
        seed_records.append({'entry_sha':h,'flagged':r['flagged'],'repository':r['repo'],'entry_name':r['name'],'eligible_candidates':len(possible),'selected_candidates':len(chosen)})
    print('Snapshot validated; seeds:',len(seeds),'unique candidate pairs:',len(pair_sources),flush=True)
    errors={}; pairs=[]; skipped=[]
    db=sqlite3.connect((root/'codeql_population.sqlite').resolve().as_uri()+'?mode=ro',uri=True)
    @lru_cache(maxsize=128)
    def signature(h):
        if h in errors: return None
        r=eligible[h]
        rec=db.execute('SELECT source,source_rowid,repository,artifact_path,entry_name,entry_size FROM population WHERE entry_sha=?',(h,)).fetchone()
        require(rec is not None,'Missing staged source record: '+h)
        data,rid,repo,artifact,name,size=rec
        require((rid,repo,artifact,name,size)==(r['rid'],r['repo'],r['artifact'],r['name'],r['size']),'Staged source metadata mismatch: '+h)
        require(isinstance(data,bytes) and len(data)==size and blob(data)==h,'Source integrity failure: '+h)
        try:
            ts=tokens(data)
            if len(ts)<MIN_TOKENS: raise ValueError('Too few tokens')
        except (tokenize.TokenError,SyntaxError,UnicodeError,ValueError) as e:
            errors[h]=type(e).__name__+': '+str(e); return None
        return len(ts),hashlib.sha256(repr(ts).encode('utf-8')).hexdigest(),shingles(ts)
    try:
        for i,((a,b), selected_by) in enumerate(sorted(pair_sources.items()),1):
            sa,sb=signature(a),signature(b)
            if sa is None or sb is None:
                skipped.append({'sha_a':a,'sha_b':b,'error_a':errors.get(a,''),'error_b':errors.get(b,'')}); continue
            score=similarity(sa[2],sb[2]); ra,rb=rows[a],rows[b]
            ar,br=set(rules[a]),set(rules[b])
            pairs.append({'sha_a':a,'sha_b':b,'repo_a':ra['repo'],'repo_b':rb['repo'],'artifact_a':ra['artifact'],'artifact_b':rb['artifact'],'file_a':ra['name'],'file_b':rb['name'],'bytes_a':ra['size'],'bytes_b':rb['size'],'tokens_a':sa[0],'tokens_b':sb[0],'token_sequence_equal':int(sa[1]==sb[1]),'similarity':f'{score:.9f}','near_duplicate':int(score>=THRESHOLD),'flagged_a':ra['flagged'],'flagged_b':rb['flagged'],'alerts_a':sum(rules[a].values()),'alerts_b':sum(rules[b].values()),'rules_a':';'.join(sorted(ar)),'rules_b':';'.join(sorted(br)),'shared_rules':';'.join(sorted(ar&br)),'a_only_rules':';'.join(sorted(ar-br)),'b_only_rules':';'.join(sorted(br-ar)),'selected_by':';'.join(sorted(selected_by))})
            if i%250==0: print('Processed',i,'/',len(pair_sources),flush=True)
    finally: db.close()
    require(len(pairs)+len(skipped)==len(pair_sources),'Pair accounting mismatch')
    near=[r for r in pairs if r['near_duplicate']]; near.sort(key=lambda r:(-float(r['similarity']),r['sha_a'],r['sha_b']))
    fields='sha_a sha_b repo_a repo_b artifact_a artifact_b file_a file_b bytes_a bytes_b tokens_a tokens_b token_sequence_equal similarity near_duplicate flagged_a flagged_b alerts_a alerts_b rules_a rules_b shared_rules a_only_rules b_only_rules selected_by'.split()
    out.mkdir(parents=True,exist_ok=False)
    write_csv(out/'seed_selection.csv',list(seed_records[0]),seed_records)
    write_csv(out/'all_scored_pairs.csv',fields,pairs)
    write_csv(out/'near_duplicate_candidates.csv',fields,near)
    write_csv(out/'skipped_pairs.csv',['sha_a','sha_b','error_a','error_b'],skipped)
    summary={'status':'passed','snapshot_through':THROUGH,'seed':SEED,'python':sys.version,'script_sha256':sha(Path(__file__)),'plan_sha256':planhash,'resolved_targets_sha256':targethash,'findings_sha256':findinghash,'resolved_targets':len(rows),'eligible_targets':len(eligible),'eligible_by_outcome':dict(Counter(str(r['flagged']) for r in eligible.values())),'seeds':len(seeds),'seeds_per_outcome':seeds_per_outcome,'seeds_without_candidates':sum(r['selected_candidates']==0 for r in seed_records),'seeds_with_truncated_candidate_list':sum(r['eligible_candidates']>r['selected_candidates'] for r in seed_records),'candidate_cap':candidates_per_seed,'minimum_byte_ratio':MIN_RATIO,'max_bytes':MAX_BYTES,'min_tokens':MIN_TOKENS,'max_tokens':MAX_TOKENS,'shingle_size':5,'similarity_threshold':THRESHOLD,'candidate_pairs':len(pair_sources),'scored_pairs':len(pairs),'skipped_pairs':len(skipped),'near_duplicate_candidates':len(near),'near_duplicate_token_equal':sum(r['token_sequence_equal'] for r in near),'near_duplicate_outcomes':dict(Counter('both_flagged' if r['flagged_a'] and r['flagged_b'] else 'neither_flagged' if not r['flagged_a'] and not r['flagged_b'] else 'discordant' for r in near)),'near_duplicate_different_rule_sets':sum(r['rules_a']!=r['rules_b'] for r in near),'note':'Outcome-stratified seeds; capped same-basename representative-only candidates; not a population estimate. Undirected pairs, no lineage, chronological or causal inference. Similarity is multiset token-shingle Jaccard; matching is heuristic. Alerts measured in selected contexts, not confirmed vulnerabilities.'}
    summary['threshold_sensitivity'] = family_sensitivity(pairs, out)
    summary['discordant_diff_count'] = export_diffs(root, near, out)
    summary['output_sha256']={str(f.relative_to(out)):sha(f) for f in sorted(out.rglob('*')) if f.is_file()}
    (out/'pilot_audit.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    print(json.dumps(summary,indent=2),flush=True)



def security_check(cwe, df, out):
    path = cwe / 'census_findings.csv'
    flagged = set(df.loc[df.flagged == 1, 'entry_sha'])
    metadata = {r.entry_sha:(r.context_id,r.repository,r.reuse_group) for r in df.itertuples(index=False) if r.flagged}
    tags, bands, severity = Counter(), Counter(), {}
    seen = set()
    missing_severity = set()
    with path.open(newline='', encoding='utf-8') as f:
        for r in csv.DictReader(f):
            if r['mapping'] != 'target' or r['context_state'] != 'resolved':
                continue
            key = (r['group_id'],r['run'],r['result'])
            require(key not in seen, 'Duplicate mapped alert')
            seen.add(key)
            h = r['entry_sha']
            require(h in flagged and metadata[h] == (int(r['group_id']),r['repository'],r['reuse_group']) and r['target_status']=='flagged', 'Invalid resolved alert attribution')
            tags[r['security_tag']] += 1
            if r['security_tag'] != 'yes':
                continue
            if not r['security_severity']:
                missing_severity.add(h)
                continue
            score = float(r['security_severity'])
            require(np.isfinite(score) and 0 <= score <= 10,'Invalid severity score')
            severity[h] = max(severity.get(h,0),score)
    require(set(tags)=={'yes'}, 'Non-security or unknown rule tags present; do not report unfiltered summaries as security-only')
    require(set(severity) | missing_severity == flagged, 'Flagged target reconciliation failed')
    require(not missing_severity, 'Missing severity metadata; inspect before severity reporting')
    for score in severity.values():
        bands['Critical' if score>=9 else 'High' if score>=7 else 'Medium' if score>=4 else 'Low'] += 1
    result = {'status':'passed','findings_sha256':sha(path),'security_tag_counts':dict(tags),
              'resolved_mapped_security_alerts':len(seen),'resolved_security_flagged_targets':len(flagged),
              'resolved_targets':len(df),'security_alert_positive_percent':100*len(flagged)/len(df),
              'highest_rule_severity_by_target':{k:bands[k] for k in ('Critical','High','Medium','Low')},
              'note':'Rule-level severity, not a case-specific CVSS assessment.'}
    (out/'security_validation.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    print(json.dumps(result,indent=2),flush=True)
    return result


def family_sensitivity(pairs, out):
    # Connected components of observed edges only: not all-pairs equivalence or lineage.
    summaries=[]; membership=[]
    for threshold in (.7,.8,.9,.95):
        edges=[r for r in pairs if float(r['similarity'])>=threshold]
        parent={}
        def find(x):
            parent.setdefault(x,x)
            while parent[x]!=x:
                parent[x]=parent[parent[x]]; x=parent[x]
            return x
        def union(a,b):
            a,b=find(a),find(b)
            if a!=b: parent[max(a,b)]=min(a,b)
        flags={}
        for r in edges:
            a,b=r['sha_a'],r['sha_b']; union(a,b)
            flags[a]=r['flagged_a']; flags[b]=r['flagged_b']
        components=defaultdict(list)
        for h in parent: components[find(h)].append(h)
        mixed=sum(len({flags[h] for h in hs})>1 for hs in components.values())
        outcomes=Counter('both_flagged' if r['flagged_a'] and r['flagged_b'] else 'neither_flagged' if not r['flagged_a'] and not r['flagged_b'] else 'discordant' for r in edges)
        summaries.append({'threshold':threshold,'pairs':len(edges),'distinct_targets':len(parent),'observed_components':len(components),'mixed_outcome_components':mixed,'largest_component':max(map(len,components.values()),default=0),'both_flagged':outcomes['both_flagged'],'neither_flagged':outcomes['neither_flagged'],'discordant':outcomes['discordant'],'different_rule_sets':sum(r['rules_a']!=r['rules_b'] for r in edges)})
        for component,hs in sorted(components.items()):
            for h in sorted(hs): membership.append({'threshold':threshold,'component_id':component,'entry_sha':h,'flagged':flags[h]})
    write_csv(out/'threshold_summary.csv',list(summaries[0]),summaries)
    write_csv(out/'component_membership.csv',['threshold','component_id','entry_sha','flagged'],membership)
    return summaries


def export_diffs(root, near, out):
    # Export all observed rule-discordant pairs at the primary threshold. No source is run.
    diff_dir=out/'discordant_diffs'; diff_dir.mkdir()
    count=0
    with sqlite3.connect((root/'codeql_population.sqlite').resolve().as_uri()+'?mode=ro',uri=True) as db:
        for r in near:
            if r['rules_a']==r['rules_b']: continue
            sources=[]
            for side in ('a','b'):
                h=r['sha_'+side]
                rec=db.execute('SELECT source,entry_size FROM population WHERE entry_sha=?',(h,)).fetchone()
                require(rec is not None,'Missing diff source')
                data,size=rec
                require(isinstance(data,bytes) and len(data)==size and blob(data)==h,'Diff source integrity failure')
                # Respect Python source encoding; do not execute.
                encoding,_=tokenize.detect_encoding(io.BytesIO(data).readline)
                sources.append(data.decode(encoding).splitlines())
            count+=1
            header=json.dumps(r,indent=2,ensure_ascii=True)
            diff='\n'.join(difflib.unified_diff(*sources,fromfile=r['sha_a'],tofile=r['sha_b'],n=5,lineterm=''))
            (diff_dir/f'pair_{count:05d}.txt').write_text(header+'\n\n'+diff+'\n',encoding='utf-8')
    return count


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,default=Path('/mnt/scratch/users')/os.environ['USER']/'gitskills')
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--extractor',type=Path,default=Path(__file__).with_name('extract_census_findings.py'))
    p.add_argument('--seeds-per-outcome',type=int,default=500)
    p.add_argument('--candidates-per-seed',type=int,default=25)
    p.add_argument('--skip-clones',action='store_true',help='Run final census statistics only')
    a=p.parse_args(); root=a.root.resolve(); out=a.output.resolve()
    require(0<a.seeds_per_outcome<=1000 and 0<a.candidates_per_seed<=100,'Invalid clone limits')
    require(not out.exists(),'Choose a new output directory; existing results are not overwritten')
    require(out!=root and not any(out.is_relative_to(root/x) for x in ('codeql_census','codeql_pilot_v2','cwe_snapshot_82532','reuse_models_82532','clone_pilot_82532')),'Unsafe output location')
    require(sha(a.extractor)==EXTRACTOR_HASH,'Extractor differs from validated snapshot version')
    require(sha(root/'codeql_plan.sqlite')==PLAN_HASH,'Plan checksum mismatch')
    out.mkdir(parents=True,exist_ok=False)
    audit={'status':'incomplete','through':THROUGH,'pipeline_sha256':sha(Path(__file__)),'extractor_sha256':EXTRACTOR_HASH,'plan_sha256':PLAN_HASH,'stages':{},'clone_parameters':{'seeds_per_outcome':a.seeds_per_outcome,'candidate_cap':a.candidates_per_seed,'seed':SEED,'primary_threshold':THRESHOLD,'skipped':a.skip_clones}}
    stage='extraction'
    try:
        cwe=out/'cwe'; model=out/'models'
        subprocess.run([sys.executable,str(a.extractor.resolve()),'--root',str(root),'--through',str(THROUGH),'--output',str(cwe)],check=True)
        require(read_json(cwe/'findings_validation.json')['status']=='passed','Extraction failed validation')
        audit['stages'][stage]='passed'
        stage='models'
        df=run_models(root,cwe,model)
        audit['stages'][stage]='passed'
        stage='security_tag_and_severity_validation'
        security=security_check(cwe,df,out)
        audit['stages'][stage]='passed'
        stage='expanded_clone_search'
        if a.skip_clones: audit['stages'][stage]='skipped by request'
        else:
            run_clones(root,model,cwe,out/'clones',security,a.seeds_per_outcome,a.candidates_per_seed)
            audit['stages'][stage]='passed'
        require(sha(root/'codeql_plan.sqlite')==PLAN_HASH,'Plan changed during analysis')
        audit['status']='passed'
    except Exception as e:
        audit.update(status='failed',failed_stage=stage,error=f'{type(e).__name__}: {e}')
        raise
    finally:
        audit['output_sha256']={str(f.relative_to(out)):sha(f) for f in sorted(out.rglob('*')) if f.is_file() and f.name!='pipeline_audit.json'}
        (out/'pipeline_audit.json').write_text(json.dumps(audit,indent=2),encoding='utf-8')
    print('FINAL PIPELINE PASSED:',out,flush=True)


if __name__=='__main__':
    main()
