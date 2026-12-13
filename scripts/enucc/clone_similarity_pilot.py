#!/usr/bin/env python3
"""Bounded, outcome-stratified near-duplicate discovery on snapshot 82532.
No source is executed. Candidate pairs are undirected and not a random clone sample.
"""
import argparse, csv, hashlib, io, json, os, random, sqlite3, sys, tokenize
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path, PurePosixPath

THROUGH = 82532
SEED = 49
MAX_BYTES = 262144
MIN_TOKENS = 50
MAX_TOKENS = 50000
MIN_RATIO = .7
THRESHOLD = .8


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda: f.read(1024 * 1024), b''):
            h.update(b)
    return h.hexdigest()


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


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,default=Path('/mnt/scratch/users')/os.environ.get('USER','')/'gitskills')
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--seeds-per-outcome',type=int,default=100)
    p.add_argument('--candidates-per-seed',type=int,default=25)
    args=p.parse_args(); root=args.root; out=args.output
    require(not out.exists(), 'Output directory already exists')
    require(0 < args.seeds_per_outcome <= 1000 and 0 < args.candidates_per_seed <= 100,'Invalid pilot bounds')
    model=root/'reuse_models_82532'; cwe=root/'cwe_snapshot_82532'
    audit=json.loads((model/'model_audit.json').read_text()); va=json.loads((cwe/'findings_validation.json').read_text())
    require(audit['status']==va['status']=='passed' and audit['through']==va['through']==THROUGH,'Invalid snapshot')
    planhash=sha(root/'codeql_plan.sqlite')
    require(audit['plan_sha256']==va['plan_sha256']==planhash,'Plan mismatch')
    require(audit['configuration']==va['configuration'],'Configuration mismatch')
    target_path=model/'resolved_targets.csv'; findings_path=cwe/'census_findings.csv'
    targethash=sha(target_path); findinghash=sha(findings_path)
    require(targethash==audit['outputs_sha256']['resolved_targets.csv'],'Resolved targets CSV mismatch')
    rows={}
    with target_path.open(newline='',encoding='utf-8') as f:
        for r in csv.DictReader(f):
            h=r['entry_sha']; require(h not in rows,'Duplicate target')
            require(r['flagged'] in ('0','1'),'Unexpected outcome')
            rows[h]={'flagged':int(r['flagged']),'size':int(r['size_bytes']),'repo':r['repository'],'gid':int(r['context_id']),'group':r['reuse_group']}
    require(len(rows)==248216 and sum(x['flagged'] for x in rows.values())==6986,'Unexpected snapshot population')
    require(Counter((r['group'],r['flagged']) for r in rows.values())==Counter({('A',0):223471,('A',1):6406,('B',0):16091,('B',1):510,('C',0):1601,('C',1):70,('D',0):67}),'Unexpected group counts')
    rules=defaultdict(Counter); seen=set()
    with findings_path.open(newline='',encoding='utf-8') as f:
        for r in csv.DictReader(f):
            if r['mapping']!='target' or r['context_state']!='resolved': continue
            h=r['entry_sha']; require(r['security_tag']=='yes' and h in rows and rows[h]['flagged']==1,'Invalid finding')
            require(int(r['group_id'])==rows[h]['gid'] and r['repository']==rows[h]['repo'] and r['target_status']=='flagged','Finding metadata mismatch')
            key=(r['group_id'],r['run'],r['result']); require(key not in seen,'Duplicate finding'); seen.add(key)
            require(bool(r['rule_id']),'Missing rule ID'); rules[h][r['rule_id']]+=1
    require(len(seen)==14039 and set(rules)=={h for h,r in rows.items() if r['flagged']},'Alert reconciliation failed')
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
        require(len(pool)>=args.seeds_per_outcome,'Not enough seeds')
        seeds.extend(rng.sample(pool,args.seeds_per_outcome))
    seed_records=[]; pair_sources=defaultdict(list)
    for h in seeds:
        r=eligible[h]; name=PurePosixPath(r['name']).name.casefold(); possible=[]
        for k in blocks[name]:
            other=eligible[k]
            if k==h or other['repo']==r['repo']: continue
            if min(r['size'],other['size'])/max(r['size'],other['size']) < MIN_RATIO: continue
            possible.append(k)
        possible.sort(key=lambda k:(abs(eligible[k]['size']-r['size']),k))
        chosen=possible[:args.candidates_per_seed]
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
    summary={'status':'passed','snapshot_through':THROUGH,'seed':SEED,'python':sys.version,'script_sha256':sha(Path(__file__)),'plan_sha256':planhash,'resolved_targets_sha256':targethash,'findings_sha256':findinghash,'resolved_targets':len(rows),'eligible_targets':len(eligible),'eligible_by_outcome':dict(Counter(str(r['flagged']) for r in eligible.values())),'seeds':len(seeds),'seeds_per_outcome':args.seeds_per_outcome,'seeds_without_candidates':sum(r['selected_candidates']==0 for r in seed_records),'seeds_with_truncated_candidate_list':sum(r['eligible_candidates']>r['selected_candidates'] for r in seed_records),'candidate_cap':args.candidates_per_seed,'minimum_byte_ratio':MIN_RATIO,'max_bytes':MAX_BYTES,'min_tokens':MIN_TOKENS,'max_tokens':MAX_TOKENS,'shingle_size':5,'similarity_threshold':THRESHOLD,'candidate_pairs':len(pair_sources),'scored_pairs':len(pairs),'skipped_pairs':len(skipped),'near_duplicate_candidates':len(near),'near_duplicate_token_equal':sum(r['token_sequence_equal'] for r in near),'near_duplicate_outcomes':dict(Counter('both_flagged' if r['flagged_a'] and r['flagged_b'] else 'neither_flagged' if not r['flagged_a'] and not r['flagged_b'] else 'discordant' for r in near)),'near_duplicate_different_rule_sets':sum(r['rules_a']!=r['rules_b'] for r in near),'note':'Outcome-stratified seeds; capped same-basename representative-only candidates; not a population estimate. Undirected pairs, no lineage, chronological or causal inference. Similarity is multiset token-shingle Jaccard; matching is heuristic. Alerts measured in selected contexts, not confirmed vulnerabilities.'}
    summary['output_sha256']={f.name:sha(f) for f in out.glob('*.csv')}
    (out/'pilot_audit.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    print(json.dumps(summary,indent=2),flush=True)


if __name__=='__main__': main()
