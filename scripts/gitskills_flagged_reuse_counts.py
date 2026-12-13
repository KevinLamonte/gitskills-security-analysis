"""Join positive CodeQL context-consistency hashes to the eligible Python census frame.
No source is extracted or executed. Reads only metadata from the local staging database.
"""
import argparse, csv, hashlib, json, sqlite3
from collections import Counter, defaultdict
from pathlib import Path

def require(ok, msg):
    if not ok: raise ValueError(msg)

def digest(p):
    with p.open('rb') as f: return hashlib.file_digest(f, 'sha256').hexdigest()

def rows(p):
    with p.open(encoding='utf-8-sig', newline='') as f: return list(csv.DictReader(f))

def run(context, stage, output):
    summary=json.loads((context/'summary.json').read_text(encoding='utf-8-sig'))
    for name in ('hash_summary.csv','occurrences.csv'):
        require(digest(context/name)==summary['output_sha256'][name], 'Checksum mismatch: '+name)
    hashes=rows(context/'hash_summary.csv'); occ=rows(context/'occurrences.csv')
    require(len(hashes)==len({r['entry_sha'] for r in hashes})==summary['cross_repo_repeated_hashes'], 'Hash counts mismatch')
    require(len(occ)==summary['cross_repo_file_occurrences'], 'Occurrence count mismatch')
    require(dict(Counter(r['status'] for r in hashes))==summary['outcomes'], 'Outcome counts mismatch')
    grouped=defaultdict(list)
    for r in occ: grouped[r['entry_sha']].append(r)
    require(set(grouped)=={r['entry_sha'] for r in hashes}, 'Occurrence hashes mismatch')
    positive=[]
    for h in hashes:
        group=grouped[h['entry_sha']]; repos={r['repository'] for r in group}
        require(len(repos)==int(h['repositories']) and len(group)==int(h['occurrences']), 'Group mismatch')
        sigs={tuple(sorted(json.loads(r['rule_counts']).items())) for r in group}
        require(len(sigs)==int(h['distinct_rule_count_signatures']), 'Rule signature mismatch')
        require(all(sum(json.loads(r['rule_counts']).values())==int(r['alerts']) for r in group), 'Alert mismatch')
        if h['status']=='same_positive_rule_counts':
            require(len(sigs)==1 and all(int(r['alerts'])>0 for r in group), 'Positive status mismatch')
            positive.append((h,group,dict(next(iter(sigs)))))
    con=sqlite3.connect(stage.resolve(strict=True).as_uri()+'?mode=ro',uri=True)
    con.execute('PRAGMA query_only=ON')
    meta=json.loads(con.execute("SELECT value FROM metadata WHERE key='experiment'").fetchone()[0])
    frame=dict(con.execute('SELECT reuse_group,COUNT(*) FROM population GROUP BY reuse_group'))
    require(frame==meta['population']=={'A':295206,'B':21000,'C':2107,'D':75},'Unexpected census frame')
    results=[]
    for h,group,rules in positive:
        row=con.execute('SELECT repositories,occurrences,reuse_group,source IS NOT NULL FROM population WHERE entry_sha=?',(h['entry_sha'],)).fetchone()
        r=dict(entry_sha=h['entry_sha'],observed_scanned_repositories=int(h['repositories']),observed_scanned_occurrences=int(h['occurrences']),rules=json.dumps(rules,sort_keys=True),example_path=group[0]['entry_name'])
        if row:
            r.update(eligible_dataset_repositories=row[0],eligible_dataset_occurrences=row[1],reuse_group=row[2],verified_source=bool(row[3]),match_status='matched')
        else:
            r.update(eligible_dataset_repositories='',eligible_dataset_occurrences='',reuse_group='',verified_source='',match_status='not_in_eligible_frame')
        results.append(r)
    con.close()
    results.sort(key=lambda r:(r['eligible_dataset_repositories'] if isinstance(r['eligible_dataset_repositories'],int) else -1),reverse=True)
    require(not output.exists(),'Output exists; choose a new path')
    fields=['entry_sha','example_path','rules','observed_scanned_repositories','observed_scanned_occurrences','eligible_dataset_repositories','eligible_dataset_occurrences','reuse_group','verified_source','match_status']
    with output.open('x',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(results)
    metadata=dict(positive_hashes=len(results),matched=sum(r['match_status']=='matched' for r in results),population=frame,stage_sha256=digest(stage),context_summary_sha256=digest(context/'summary.json'),context_input_sha256=summary['output_sha256'],script_sha256=digest(Path(__file__)),output_sha256=digest(output),note='Eligible frame counts only. Repositories may overlap across hashes. Observed alerts do not prove all occurrences are vulnerable.')
    output.with_suffix('.json').write_text(json.dumps(metadata,indent=2),encoding='utf-8')
    for r in results:
        print(r['example_path'], '| observed repos:',r['observed_scanned_repositories'],'| eligible repos:',r['eligible_dataset_repositories'],'|',r['rules'])
    print(json.dumps(metadata,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--context',type=Path,required=True);p.add_argument('--stage',type=Path,required=True);p.add_argument('--output',type=Path,default=Path('flagged_reuse_counts.csv'))
    a=p.parse_args();run(a.context,a.stage,a.output)
