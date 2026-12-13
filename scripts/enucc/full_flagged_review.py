#!/usr/bin/env python3
"""Prepare complete flagged-file review evidence; never execute dataset code or rerun CodeQL."""
import argparse, csv, hashlib, json, os, random, sqlite3, tempfile, zipfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote

ALLOC = {'A':120,'B':60,'C':60}
POP = {'A':8014,'B':633,'C':95}
SEED = 49
FINAL = 'final_analysis_103485'
def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def read_csv(path):
    with path.open(newline='', encoding='utf-8-sig') as f:
        return list(csv.DictReader(f))


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def ro(path):
    return sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)


def source_record(db, rid, expected):
    row = db.execute('''SELECT repo_full_name, artifact_path, entry_name, entry_sha, entry_size, content
                        FROM artifact_siblings WHERE _rowid_=?''', (rid,)).fetchone()
    require(row is not None, f'Missing source row {rid}')
    require(tuple(row[:5]) == expected, f'Source metadata differs for row {rid}')
    data = row[5].encode('utf-8') if isinstance(row[5], str) else row[5]
    require(isinstance(data, bytes), f'Non-byte source row {rid}')
    blob = hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest()
    require(len(data) == row[4] and blob == row[3], f'Source integrity mismatch row {rid}')
    return data.decode('utf-8')


def physical_locations(value):
    if isinstance(value, dict):
        if isinstance(value.get('physicalLocation'), dict):
            yield value['physicalLocation']
        for child in value.values():
            yield from physical_locations(child)
    elif isinstance(value, list):
        for child in value:
            yield from physical_locations(child)


def location_name(loc, run, names):
    a = loc.get('artifactLocation', {})
    uri = a.get('uri')
    if uri is None and isinstance(a.get('index'), int):
        i = a['index']
        artifacts = run.get('artifacts', [])
        if 0 <= i < len(artifacts):
            a = artifacts[i].get('location', {})
            uri = a.get('uri')
    # Do not guess based on basenames or arbitrary absolute paths.
    if not isinstance(uri, str) or a.get('uriBaseId') not in (None, '%SRCROOT%'):
        return None
    uri = unquote(uri)
    while uri.startswith('./'):
        uri = uri[2:]
    return uri if uri in names else None


def numbered(text, marked):
    lines = text.splitlines()
    return '\n'.join(f"{'>>>' if i in marked else '   '} {i:6d} | {line}" for i, line in enumerate(lines, 1))



def write_csv(path, fields, rows):
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows)


def sample(final, out):
    audit=read_json(final/'pipeline_audit.json')
    require(audit['status']=='passed' and audit['through']==103485,'Wrong final pipeline')
    for name in ('models/resolved_targets.csv','cwe/census_findings.csv','cwe/findings_validation.json','security_validation.json'):
        require(sha(final/name)==audit['output_sha256'][name],f'Checksum mismatch: {name}')
    targets={}; seen=set(); den=Counter()
    for r in read_csv(final/'models/resolved_targets.csv'):
        h=r['entry_sha']; require(h not in seen and r['flagged'] in ('0','1'),'Bad target')
        seen.add(h); den[r['reuse_group']]+=1
        if r['flagged']=='1': targets[h]=r
    require(den==Counter(A=287392,B=20707,C=2103,D=75),'Denominator mismatch')
    require(Counter(r['reuse_group'] for r in targets.values())==POP,'Flagged population mismatch')
    findings=defaultdict(list); keys=set()
    for r in read_csv(final/'cwe/census_findings.csv'):
        if (r['mapping'],r['context_state'])!=('target','resolved'): continue
        h=r['entry_sha']; t=targets[h]; key=tuple(int(r[k]) for k in ('group_id','run','result'))
        require(key not in keys and r['security_tag']=='yes' and r['target_status']=='flagged','Bad alert')
        require((r['reuse_group'],r['repository'],r['group_id'])==(t['reuse_group'],t['repository'],t['context_id']),'Alert target mismatch')
        keys.add(key); findings[h].append(r)
    require(len(keys)==17482 and set(findings)==set(targets),'Alert reconciliation failed')
    rng=random.Random(SEED); chosen=[]
    for g,n in ALLOC.items():
        chosen.extend(rng.sample(sorted(h for h,t in targets.items() if t['reuse_group']==g),n))
    rng.shuffle(chosen)
    cases=[]; alerts=[]; bycase={}
    for i,h in enumerate(chosen,1):
        cid=f'FV{i:03d}'; t=targets[h]; group=t['reuse_group']; rows=sorted(findings[h],key=lambda r:(int(r['run']),int(r['result'])))
        case=dict(case_id=cid,entry_sha=h,reuse_group=group,population_size=POP[group],sample_size=ALLOC[group],sampling_weight=POP[group]/ALLOC[group],context_id=t['context_id'],repository=t['repository'],artifact_path=rows[0]['artifact_path'],file=rows[0]['file'],source_rowid=rows[0]['source_rowid'],alert_count=len(rows))
        cases.append(case); bycase[cid]=[]
        for j,r in enumerate(rows,1):
            a=dict(case_id=cid,alert_id=f'{cid}-A{j:03d}',**r); alerts.append(a); bycase[cid].append(a)
    write_csv(out/'sample_files.csv',list(cases[0]),cases)
    write_csv(out/'sample_alerts.csv',list(alerts[0]),alerts)
    require(sha(out/'sample_files.csv')=='e776c2bffb3ead614a512092280d76822d9337413483a5eabf19e4b471710a24' and sha(out/'sample_alerts.csv')=='27b139153bfca5ad3d9af0f0059f9ebcdd6df942352cd25537424fad828b1a0e','Fixed sample differs from locally verified selection; do not redraw')
    write_csv(out/'review_alerts.csv',['case_id','alert_id','rule_id','line','classification','evidence','reviewer','review_date'],[dict(case_id=a['case_id'],alert_id=a['alert_id'],rule_id=a['rule_id'],line=a['line'],classification='',evidence='',reviewer='',review_date='') for a in alerts])
    meta={'status':'sampled','seed':SEED,'python':__import__('sys').version,'sampling_method':'stratified SRS without replacement; sorted hashes, Python Random.sample per A/B/C, shuffled presentation order','population_files':POP,'sample_files':ALLOC,'sample_alerts':len(alerts),'sample_alerts_by_group':dict(Counter(a['reuse_group'] for a in alerts)),'source_hashes':{n:audit['output_sha256'][n] for n in ('models/resolved_targets.csv','cwe/census_findings.csv','cwe/findings_validation.json')},'sample_sha256':sha(out/'sample_files.csv'),'alerts_sha256':sha(out/'sample_alerts.csv'),'script_sha256':sha(Path(__file__))}
    (out/'sampling_metadata.json').write_text(json.dumps(meta,indent=2),encoding='utf-8')
    return cases,bycase,meta


def evidence(case, alerts, plan, db, folder, path):
    cid=case['case_id']; gid=int(case['context_id']); h=case['entry_sha']; name=case['file']
    context=plan.execute('SELECT repository,artifact_path FROM contexts WHERE id=?',(gid,)).fetchone()
    require(context==(case['repository'],case['artifact_path']),cid+': context mismatch')
    target=plan.execute('SELECT reuse_group,repositories,source_rowid,entry_name,entry_size FROM targets WHERE group_id=? AND entry_sha=?',(gid,h)).fetchone()
    require(target is not None and (target[0],str(target[2]),target[3])==(case['reuse_group'],case['source_rowid'],name),cid+': target mismatch')
    file_rows=list(plan.execute('SELECT source_rowid,entry_name,entry_sha,entry_size FROM files WHERE group_id=?',(gid,)))
    names={r[1]:r for r in file_rows}
    require(len(names)==len(file_rows) and names.get(name)==(target[2],name,h,target[4]),cid+': context files mismatch')
    archive=folder/f'group_{gid:07d}.zip'
    with zipfile.ZipFile(archive) as z:
        g=json.loads(z.read('summary.json')); doc=json.loads(z.read('results.sarif').decode('utf-8-sig'))
    require((g['group_id'],g['repository'],g['artifact_path'],g['state'])==(gid,*context,case['context_state']),cid+': archive mismatch')
    ts=[t for t in g['targets'] if t['entry_sha']==h]
    require(len(ts)==1 and ts[0]['status']==case['target_status'] and ts[0]['entry_name']==name and ts[0]['alerts']==len(alerts),cid+': target alert count mismatch')
    matches=[f for f in g['findings'] if f['file']==name]
    require(len(matches)==len(alerts) and {(f['run'],f['result']) for f in matches}=={(int(a['run']),int(a['result'])) for a in alerts},cid+': mapped alert set mismatch')
    mapped={(f['run'],f['result']):f for f in matches}
    marked=defaultdict(set); missing=[]
    with path.open('w',encoding='utf-8') as f:
        print(f"{cid} | {name} | {len(alerts)} mapped alerts | {case['context_state']}\nTreat source as data, never execute it.\nArchive SHA-256: {sha(archive)}",file=f)
        for a in alerts:
            ri,ai=int(a['run']),int(a['result']); run=doc['runs'][ri]; result=run['results'][ai]; rec=mapped[(ri,ai)]
            loc=result['locations'][0]['physicalLocation']; region=loc.get('region',{})
            require((rec['rule'],str(rec['line']))==(a['rule_id'],a['line']) and result['ruleId']==a['rule_id'] and str(region.get('startLine',''))==a['line'] and str(region.get('startColumn') or '')==a['column'] and loc.get('artifactLocation',{}).get('uri','')==a['raw_uri'],cid+': alert provenance mismatch')
            rules=[r for r in run['tool']['driver']['rules'] if r['id']==a['rule_id']]
            require(len(rules)==1 and 'security' in rules[0]['properties']['tags'] and float(rules[0]['properties']['security-severity'])==float(a['security_severity']),cid+': rule metadata mismatch')
            marked[name].add(int(a['line']))
            for loc in physical_locations(result):
                src=location_name(loc,run,names)
                if src is None: missing.append({'alert_id':a['alert_id'],'location':loc})
                else:
                    line=loc.get('region',{}).get('startLine'); marked[src]
                    if isinstance(line,int): marked[src].add(line)
            print('\nALERT:',a['alert_id'],file=f)
            print('Original SARIF:',json.dumps(result,ensure_ascii=False,indent=2),file=f)
            print('Rule metadata:',json.dumps(rules[0],ensure_ascii=False,indent=2),file=f)
        print('\nUnmatched SARIF locations:',json.dumps(missing,ensure_ascii=False,indent=2),file=f)
        print('Other context files (not included):',json.dumps(sorted(set(names)-set(marked))),file=f)
        for src in [name]+sorted(set(marked)-{name}):
            rid,_,blob,size=names[src]; text=source_record(db,rid,(*context,src,blob,size))
            print(f'\n--- VERIFIED FULL SOURCE: {src} | Git blob {blob} | {size} bytes ---',file=f)
            print(numbered(text,marked[src]),file=f)
    return len(missing)




def full_index(final, out):
    # Reproduce the original fixed sample, keeping existing case and alert IDs.
    with tempfile.TemporaryDirectory() as tmp:
        old, old_alerts, meta = sample(final, Path(tmp))
    originals = {r['entry_sha']: r['case_id'] for r in old}
    audit = read_json(final/'pipeline_audit.json')
    rows = [r for r in read_csv(final/'cwe/census_findings.csv') if r['mapping']=='target']
    by_hash = defaultdict(list); keys = set()
    for r in rows:
        require(r['security_tag']=='yes', 'Non-security target finding')
        key = tuple(int(r[k]) for k in ('group_id','run','result'))
        require(key not in keys, 'Duplicate SARIF ID'); keys.add(key)
        by_hash[r['entry_sha']].append(r)
    states = Counter(); counts = Counter(); cases=[]; alerts=[]; bycase={}
    ordered = [r['entry_sha'] for r in old] + sorted(set(by_hash)-set(originals))
    for i,h in enumerate(ordered,1):
        items = sorted(by_hash[h],key=lambda r:(int(r['run']),int(r['result'])))
        r=items[0]; state=r['context_state']; status=r['target_status']
        require((state,status) in [('resolved','flagged'),('diagnostic_unresolved','flagged_context_unresolved')], 'Unexpected target state')
        fields=('group_id','repository','artifact_path','file','source_rowid','reuse_group','context_state','target_status')
        require(all(tuple(x[k] for k in fields)==tuple(r[k] for k in fields) for x in items),'Inconsistent target provenance')
        cid=originals.get(h, f'ALL{i:05d}')
        case=dict(case_id=cid,entry_sha=h,reuse_group=r['reuse_group'],context_state=state,target_status=status,context_id=r['group_id'],repository=r['repository'],artifact_path=r['artifact_path'],file=r['file'],source_rowid=r['source_rowid'],alert_count=len(items),original_sample='yes' if h in originals else 'no')
        cases.append(case); states[state]+=1; counts[state]+=len(items); bycase[cid]=[]
        for j,a in enumerate(items,1):
            record=dict(case_id=cid,alert_id=f'{cid}-A{j:03d}',**a)
            alerts.append(record); bycase[cid].append(record)
        if h in originals: require(bycase[cid]==old_alerts[cid], 'Existing sample alert IDs changed')
    require(states==Counter(resolved=8742,diagnostic_unresolved=76),'Full file population mismatch')
    require(counts==Counter(resolved=17482,diagnostic_unresolved=144),'Full alert population mismatch')
    write_csv(out/'all_files.csv',list(cases[0]),cases)
    write_csv(out/'all_alerts.csv',list(alerts[0]),alerts)
    write_csv(out/'review_register.csv',['case_id','alert_id','rule_id','line','proposed_classification','evidence','reviewer','human_classification','human_evidence'],[dict(case_id=a['case_id'],alert_id=a['alert_id'],rule_id=a['rule_id'],line=a['line'],proposed_classification='',evidence='',reviewer='',human_classification='',human_evidence='') for a in alerts])
    metadata={'status':'indexed','files_by_context_state':dict(states),'alerts_by_context_state':dict(counts),'original_sample_ids_preserved':240,'original_sample_alert_ids_preserved':442,'source_sha256':audit['output_sha256']['cwe/census_findings.csv'],'script_sha256':sha(Path(__file__)),'index_sha256':{n:sha(out/n) for n in ['all_files.csv','all_alerts.csv','review_register.csv']}}
    (out/'index_audit.json').write_text(json.dumps(metadata,indent=2),encoding='utf-8')
    return cases,bycase,metadata


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,default=Path('/mnt/scratch/users')/os.environ['USER']/'gitskills')
    p.add_argument('--final',type=Path); p.add_argument('--output',type=Path,required=True)
    p.add_argument('--index-only',action='store_true'); p.add_argument('--shard-size',type=int,default=250)
    args=p.parse_args(); require(args.shard_size>0,'Invalid shard size')
    root=args.root.resolve(); final=(args.final or root/FINAL).resolve(); out=args.output.resolve()
    require(not out.exists(),'Output already exists: choose a new directory to avoid overwriting review records')
    out.mkdir(parents=True); cases,bycase,meta=full_index(final,out)
    print(json.dumps(meta,indent=2),flush=True)
    if args.index_only: return
    v=read_json(final/'cwe/findings_validation.json'); require(v['status']=='passed' and v['through']==103485,'Wrong findings audit')
    require(sha(root/'codeql_plan.sqlite')==v['plan_sha256'],'Plan hash mismatch')
    batchmap={}; verified=set(); manifest=[]; failures=[]; shards=[]
    for b in v['batches']:
        for gid in range(b['start'],b['end']+1):
            require(gid not in batchmap,'Overlapping ranges'); batchmap[gid]=b
    require(set(batchmap)==set(range(1,103486)),'Batch coverage mismatch')
    # Separate unresolved scan contexts, whose evidence is incomplete by definition.
    # Keep original 240-case IDs and package by context for locality.
    groups=[('resolved', [c for c in cases if c['context_state']=='resolved']), ('unresolved',[c for c in cases if c['context_state']!='resolved'])]
    with ro(root/'codeql_plan.sqlite') as plan, ro(root/'agent_skills_release.db') as db:
        for label, members in groups:
            members.sort(key=lambda c:(int(c['context_id']),c['case_id']))
            for start in range(0,len(members),args.shard_size):
                subset=members[start:start+args.shard_size]; shard=out/f'{label}_{start//args.shard_size+1:03d}.zip'; local=[]
                with tempfile.TemporaryDirectory(dir=out) as tmp, zipfile.ZipFile(shard,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
                    for case in subset:
                        cid=case['case_id']; b=batchmap[int(case['context_id'])]; folder=Path(b['path']); path=Path(tmp)/f'{cid}.txt'
                        try:
                            if folder not in verified:
                                require(sha(folder/'summary.json')==b['summary_sha256'] and sha(folder/'experiment.json')==b['experiment_sha256'],'Batch evidence changed'); verified.add(folder)
                            missing=evidence(case,bycase[cid],plan,db,folder,path)
                            rec=dict(case_id=cid,entry_sha=case['entry_sha'],archive=shard.name,file='cases/'+path.name,sha256=sha(path),unmatched_locations=missing,alert_count=case['alert_count'],context_state=case['context_state'])
                            z.write(path,rec['file']); local.append(rec); manifest.append(rec)
                        except Exception as exc:
                            failures.append(dict(case_id=cid,entry_sha=case['entry_sha'],context_state=case['context_state'],alert_count=case['alert_count'],error=f'{type(exc).__name__}: {exc}'))
                        finally:
                            if path.exists(): path.unlink()
                    z.writestr('manifest.json',json.dumps(local,indent=2))
                shards.append(dict(file=shard.name,sha256=sha(shard),files=len(local)))
                print(f'Attempted {len(manifest)+len(failures)}/{len(cases)}; evidence {len(manifest)}; errors {len(failures)}',flush=True)
                # Save progress after each completed shard (no need to parse console logs).
                (out/'progress.json').write_text(json.dumps(dict(prepared=len(manifest),failed=len(failures),total=len(cases),shards=shards),indent=2),encoding='utf-8')
    require(len(manifest)+len(failures)==len(cases),'Evidence accounting mismatch')
    require(sum(x['alert_count'] for x in manifest+failures)==sum(counts for counts in meta['alerts_by_context_state'].values()),'Alert accounting mismatch')
    (out/'evidence_manifest.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    (out/'extraction_errors.json').write_text(json.dumps(failures,indent=2),encoding='utf-8')
    result=dict(status='passed' if not failures else 'incomplete',prepared_files=len(manifest),prepared_alerts=sum(x['alert_count'] for x in manifest),failed_files=len(failures),unmatched_sarif_locations=sum(x['unmatched_locations'] for x in manifest),shards=shards,index=meta)
    (out/'evidence_audit.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    print(json.dumps(result,indent=2),flush=True)
    if failures: raise SystemExit(2)

if __name__=='__main__': main()
