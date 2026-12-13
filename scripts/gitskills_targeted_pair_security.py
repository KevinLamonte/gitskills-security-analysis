"""Scan all candidate pairs from a completed flagged-family search.
Reuses the prior contextual scanner unchanged. Does not execute dataset source.
Keep this script alongside gitskills_pair_security.py and
 gitskills_flagged_family_search.py. Python 3.10+.
"""
import argparse, csv, json, math, re, sqlite3, subprocess, sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import gitskills_pair_security as scan
import gitskills_flagged_family_search as search

NAMES=('anchor_summary.csv','candidate_similarity.csv','rejected_records.csv')
EXTRA=['anchor_id','original_rule_counts','reference_reproduced','interpretation_status']

def exact_key(r, side):
    return scan.side_key(r,side)

def verify_source(con,key):
    rows=list(con.execute(f'SELECT s.entry_size,s.content FROM artifact_siblings s WHERE s.repo_full_name=? AND s.artifact_path=? AND s.entry_name=? AND s.entry_sha=? AND {search.FILTER}',key))
    scan.require(len(rows)==1,'Expected exactly one eligible source: '+str(key))
    return search.fingerprints(search.verified(key[3],*rows[0]))

def load(search_dir,db):
    meta=json.loads((search_dir/'experiment.json').read_text(encoding='utf-8-sig'))
    scan.require(meta['status']=='completed','Search not completed')
    scan.require(meta['database_size']==db.stat().st_size and meta['database_mtime_ns']==db.stat().st_mtime_ns,'Database size or mtime changed; investigate before proceeding')
    for n in NAMES:
        scan.require(scan.digest(search_dir/n)==meta['outputs'][n],'Search output checksum mismatch: '+n)
    scan.require(scan.digest(Path(search.__file__))==meta['script_sha256'],'Family search script changed')
    anchors=scan.read_csv(search_dir/NAMES[0]); raw=scan.read_csv(search_dir/NAMES[1])
    by_id={r['anchor_id']:r for r in anchors}
    scan.require(len(by_id)==len(anchors)==meta['anchor_contexts'],'Anchor count mismatch')
    scan.require(dict(Counter(r['status'] for r in anchors))==meta['anchor_statuses'],'Anchor status mismatch')
    scan.require(sum(int(r['alert_occurrences']) for r in anchors)==meta['alert_occurrences'],'Original alert count mismatch')
    scan.require(len(raw)==meta['scored_pairs']>0,'Candidate count mismatch or empty search')
    scan.require(len({(r['anchor_id'],r['candidate_sha']) for r in raw})==len(raw),'Duplicate candidate')
    counts=Counter(r['anchor_id'] for r in raw)
    for aid,r in by_id.items():
        scan.require(counts[aid]==(int(r['scored_candidate_hashes']) if r['status']=='completed' else 0),'Candidate count per anchor mismatch')
        rules=dict(json.loads(r['rule_ids']))
        scan.require(all(k and isinstance(v,int) and v>0 for k,v in rules.items()) and sum(rules.values())==int(r['alert_occurrences']),'Invalid original rule counts')
    pairs=[]
    for i,r in enumerate(raw,1):
        anchor=by_id[r['anchor_id']]
        scan.require(anchor['status']=='completed' and exact_key(r,'reference')==tuple(anchor[k] for k in search.KEYS) and r['skill_name']==anchor['skill_name'],'Anchor identity mismatch')
        scan.require(r['reference_repository']!=r['candidate_repository'] and r['reference_sha']!=r['candidate_sha'],'Not a cross-repository distinct-hash pair')
        scan.require(all(0<=float(r[k])<=1 for k in ('content_similarity','structural_similarity')),'Invalid similarity score')
        pairs.append(dict(r,case=f'pair_{i:03d}',similarity=r['content_similarity']))
    return meta,by_id,pairs

def compare(p,keys,summaries,findings,anchors):
    row=scan.compare(p,keys,summaries,findings)
    original=dict(json.loads(anchors[p['anchor_id']]['rule_ids']))
    row.update(anchor_id=p['anchor_id'],original_rule_counts=json.dumps(original,sort_keys=True),reference_reproduced='not_assessable',interpretation_status='incomplete')
    if row['reference_status']=='completed':
        cid=row['reference_context']
        observed=dict(Counter(f['rule_id'] for f in findings if f['context']==cid and f['scope']=='target'))
        row['reference_reproduced']='yes' if observed==original else 'no'
        if observed!=original: row['interpretation_status']='reference_rule_counts_not_reproduced'
        elif row['comparison_status']!='incomplete': row['interpretation_status']='comparable_rule_counts'
    return row

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--database',type=Path,required=True)
    p.add_argument('--search-dir',type=Path,required=True)
    p.add_argument('--codeql',type=Path,required=True)
    p.add_argument('--threads',type=int,default=2)
    a=p.parse_args(); scan.require(a.threads>0,'Threads must be positive')
    db=a.database.resolve(strict=True); root=a.search_dir.resolve(strict=True); cli=str(a.codeql.resolve(strict=True))
    meta,anchors,pairs=load(root,db)
    version=subprocess.check_output([cli,'version'],text=True)
    scan.require(re.search(r'(?<![\d.])2\.27\.6(?!\d|\.\d)',version) is not None,'Expected CodeQL 2.27.6')
    keys={}
    for r in pairs:
        for side in ('reference','candidate'):
            key=exact_key(r,side)
            if key not in keys: keys[key]=f'context_{len(keys)+1:03d}'
    with sqlite3.connect(db.as_uri()+'?mode=ro',uri=True) as con:
        con.execute('PRAGMA query_only=ON'); con.execute('BEGIN')
        fp={key:verify_source(con,key) for key in keys}
        for r in pairs:
            x,y=(fp[exact_key(r,s)] for s in ('reference','candidate'))
            for i,k in enumerate(('content_similarity','structural_similarity')):
                scan.require(math.isclose(search.score(x[i],y[i]),float(r[k]),rel_tol=0,abs_tol=1e-12),'Similarity not reproduced: '+r['case']+' '+k)
        out=root/('targeted_pair_security_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')); out.mkdir()
        scan.save_json(out/'experiment.json',dict(database=str(db),database_size=db.stat().st_size,database_mtime_ns=db.stat().st_mtime_ns,search_dir=str(root),search_metadata_sha256=scan.digest(root/'experiment.json'),search_outputs=meta['outputs'],original_findings_sha256=meta['findings_sha256'],script_sha256=scan.digest(Path(__file__)),scanner_sha256=scan.digest(Path(scan.__file__)),search_script_sha256=scan.digest(Path(search.__file__)),python=sys.version,codeql_version=version,query_pack=scan.PACK,threads=a.threads,filter=scan.FILTER,build_mode='none',pairs=len(pairs),designated_contexts=len(keys),selection='All scored pairs from alert-conditioned search; no threshold applied',note='Context and code both may differ; no direction, causal or vulnerability prevalence inference. Reproduction compares rule counts, not individual alert identity.'))
        scan.write_csv(out/'selected_pairs.csv',pairs,list(pairs[0]))
        scan.write_csv(out/'anchor_summary.csv',list(anchors.values()),list(next(iter(anchors.values()))))
        print('Verified pairs:',len(pairs),'| designated contexts:',len(keys),flush=True)
        print('Output:',out,flush=True)
        summaries={}; findings=[]
        for key,cid in keys.items():
            row,fs=scan.scan(con,out/cid,cid,key,cli,a.threads)
            summaries[cid]=row; findings.extend(fs)
            scan.save_json(out/cid/'checkpoint.json',dict(summary=row,findings=fs))
            scan.write_csv(out/'context_summary.csv',list(summaries.values()),scan.FIELDS)
            scan.write_csv(out/'findings.csv',findings,scan.FIND)
            results=[compare(r,keys,summaries,findings,anchors) for r in pairs]
            scan.write_csv(out/'pair_comparison.csv',results,scan.PAIR+EXTRA)
            print(cid,row['status'],'target alerts:',row.get('target_alerts','not measured'),row['error'],flush=True)
    print('Context statuses:',dict(Counter(r['status'] for r in summaries.values())))
    print('Pair comparison statuses:',dict(Counter(r['comparison_status'] for r in results)))
    print('Interpretation statuses:',dict(Counter(r['interpretation_status'] for r in results)))
    print('Output:',out)

if __name__=='__main__': main()
