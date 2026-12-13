"""Inventory nonidentical cross-repository candidates for previously flagged representatives.
Read-only SQLite; never executes or exports dataset source. Python 3.12 recommended.
"""
import argparse, csv, hashlib, io, json, sqlite3, sys, token, tokenize
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

FILTER = """s.entry_type='file' AND lower(s.entry_name) LIKE '%.py'
AND s.content_fetched=1 AND s.content IS NOT NULL AND length(s.content)>0
AND s.entry_sha IS NOT NULL AND trim(s.entry_sha)!='' AND s.entry_size>0
AND instr(s.content,char(0))=0 AND instr(s.entry_name,'__MACOSX')=0
AND s.entry_name NOT GLOB '._*' AND s.entry_name NOT GLOB '*/._*'"""
KEYS = ('repository','artifact_path','entry_name','entry_sha')

def digest(data): return hashlib.sha256(data).hexdigest()
def verified(sha,size,content):
    data = content.encode('utf-8') if isinstance(content,str) else content
    if not isinstance(data,bytes) or len(data)!=size or hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()!=sha:
        raise ValueError('Git blob SHA-1 or byte-size mismatch')
    return data

def fingerprints(data):
    ignored={tokenize.ENCODING,tokenize.COMMENT,tokenize.NL,tokenize.ENDMARKER}
    markers={tokenize.INDENT,tokenize.DEDENT,tokenize.NEWLINE}
    literals={tokenize.STRING}
    if hasattr(token,'FSTRING_MIDDLE'): literals.add(token.FSTRING_MIDDLE)
    seq=[(t.type,'' if t.type in markers else t.string) for t in tokenize.tokenize(io.BytesIO(data).readline) if t.type not in ignored]
    if len(seq)<5: raise ValueError('Insufficient tokens')
    struct=[(k,'<LITERAL>' if k in literals else v) for k,v in seq]
    return tuple({tuple(s[i:i+5]) for i in range(len(s)-4)} for s in (seq,struct))

def score(a,b): return len(a&b)/len(a|b)
def write_csv(path,rows,fields):
    with path.open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--database',type=Path,required=True)
    p.add_argument('--findings',type=Path,required=True)
    p.add_argument('--output-root',type=Path,default=Path(r'E:\GitSkillsResearch\modified_copy_analysis'))
    a=p.parse_args(); db=a.database.resolve(strict=True); inp=a.findings.resolve(strict=True)
    raw=inp.read_bytes()
    with io.StringIO(raw.decode('utf-8-sig'),newline='') as f:
        reader=csv.DictReader(f)
        if not set(KEYS+('scope','rule_id')).issubset(reader.fieldnames or []): raise ValueError('Unexpected findings CSV schema')
        rows=[r for r in reader if r['scope']=='representative']
    anchors=defaultdict(list)
    for r in rows:
        key=tuple(r[k] for k in KEYS)
        if not all(key): raise ValueError('Missing representative identity')
        anchors[key].append(r['rule_id'])
    if not anchors: raise ValueError('No representative alerts in input')
    out=a.output_root.resolve()/('flagged_family_search_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')); out.mkdir(parents=True)
    summary=[]; comparisons=[]; rejected=[]
    sf=['anchor_id',*KEYS,'skill_name','alert_occurrences','rule_ids','status','candidate_records','distinct_candidate_hashes','verified_candidate_hashes','scored_candidate_hashes','structural_ge_0_90','content_ge_0_90','error']
    cf=['anchor_id','skill_name','filename','reference_repository','reference_artifact','reference_sha','candidate_repository','candidate_artifact','candidate_sha','candidate_repositories','content_similarity','structural_similarity']
    ef=['anchor_id','repository','artifact_path','entry_sha','stage','error']
    meta=dict(database=str(db),database_size=db.stat().st_size,database_mtime_ns=db.stat().st_mtime_ns,findings=str(inp),findings_sha256=digest(raw),script_sha256=digest(Path(__file__).read_bytes()),python=sys.version,filter=FILTER,selection='All representative alert contexts; exact skill name and relative filename; different repository and different hash; first verified candidate location in lexical order per hash per anchor',similarity='Set Jaccard on 5 consecutive Python tokens; ignore comments and nonlogical newlines; normalize indentation and logical newline token values; structural also replaces STRING and FSTRING_MIDDLE values',threshold='0.90 exploratory summary only, not clone ground truth',status='started')
    (out/'experiment.json').write_text(json.dumps(meta,indent=2),encoding='utf-8')
    with sqlite3.connect(db.as_uri()+'?mode=ro',uri=True) as con:
        con.execute('PRAGMA query_only=ON'); con.execute('BEGIN')
        for i,(key,rules) in enumerate(sorted(anchors.items()),1):
            repo,artifact,filename,sha=key; aid=f'anchor_{i:03d}'
            row=dict(zip(KEYS,key)); row.update(anchor_id=aid,alert_occurrences=len(rules),rule_ids=json.dumps(sorted(Counter(rules).items())),status='unanalysable')
            try:
                names={r[0] for r in con.execute('SELECT name FROM artifacts WHERE repo_full_name=? AND path=?',(repo,artifact))}
                if len(names)!=1 or not isinstance(next(iter(names)),str) or not next(iter(names)).strip(): raise ValueError('Missing or ambiguous skill name')
                name=next(iter(names)); row['skill_name']=name
                src=list(con.execute(f'SELECT s.entry_size,s.content FROM artifact_siblings s WHERE s.repo_full_name=? AND s.artifact_path=? AND s.entry_name=? AND s.entry_sha=? AND {FILTER}',key))
                if len(src)!=1: raise ValueError(f'Expected one eligible reference source record, found {len(src)}')
                base=fingerprints(verified(sha,*src[0]))
                sql=f'''SELECT s.entry_sha,s.repo_full_name,s.artifact_path,s.entry_size,s.content FROM artifact_siblings s WHERE {FILTER}
                AND s.entry_name=? AND s.repo_full_name IS NOT NULL AND trim(s.repo_full_name)!='' AND s.repo_full_name!=? AND s.entry_sha!=?
                AND EXISTS (SELECT 1 FROM artifacts a WHERE a.repo_full_name=s.repo_full_name AND a.path=s.artifact_path AND a.name=?)
                ORDER BY s.entry_sha,s.repo_full_name,s.artifact_path,s.entry_size'''
                seen=set(); valid={}; repos=defaultdict(set); n=0
                for h,r,art,size,content in con.execute(sql,(filename,repo,sha,name)):
                    n+=1; seen.add(h)
                    try: data=verified(h,size,content)
                    except (ValueError,UnicodeError) as e:
                        rejected.append(dict(anchor_id=aid,repository=r,artifact_path=art,entry_sha=h,stage='source_integrity',error=str(e))); continue
                    repos[h].add(r)
                    if h not in valid: valid[h]=(r,art,data)
                local=[]
                for h,(r,art,data) in sorted(valid.items()):
                    try: fp=fingerprints(data)
                    except (SyntaxError,tokenize.TokenError,ValueError,UnicodeError) as e:
                        rejected.append(dict(anchor_id=aid,repository=r,artifact_path=art,entry_sha=h,stage='tokenisation',error=str(e))); continue
                    local.append(dict(anchor_id=aid,skill_name=name,filename=filename,reference_repository=repo,reference_artifact=artifact,reference_sha=sha,candidate_repository=r,candidate_artifact=art,candidate_sha=h,candidate_repositories=len(repos[h]),content_similarity=score(base[0],fp[0]),structural_similarity=score(base[1],fp[1])))
                local.sort(key=lambda r:(-r['structural_similarity'],-r['content_similarity'],r['candidate_sha']))
                comparisons.extend(local)
                row.update(status='completed',candidate_records=n,distinct_candidate_hashes=len(seen),verified_candidate_hashes=len(valid),scored_candidate_hashes=len(local),structural_ge_0_90=sum(r['structural_similarity']>=.9 for r in local),content_ge_0_90=sum(r['content_similarity']>=.9 for r in local))
            except (ValueError,SyntaxError,tokenize.TokenError,UnicodeError) as e:
                row['error']=str(e)
            summary.append(row)
            print(f"{aid} | {row.get('skill_name','?')} | {filename} | {row['status']} | candidates={row.get('scored_candidate_hashes','NA')} | structural >=0.90={row.get('structural_ge_0_90','NA')}",flush=True)
            write_csv(out/'anchor_summary.csv',summary,sf); write_csv(out/'candidate_similarity.csv',comparisons,cf); write_csv(out/'rejected_records.csv',rejected,ef)
    meta.update(status='completed',alert_occurrences=len(rows),anchor_contexts=len(anchors),unique_anchor_hashes=len({k[3] for k in anchors}),anchor_statuses=dict(Counter(r['status'] for r in summary)),scored_pairs=len(comparisons),rejected_records=len(rejected),outputs={n:digest((out/n).read_bytes()) for n in ('anchor_summary.csv','candidate_similarity.csv','rejected_records.csv')})
    (out/'experiment.json').write_text(json.dumps(meta,indent=2),encoding='utf-8')
    print('\nRepresentative alert occurrences:',len(rows)); print('Distinct anchor contexts:',len(anchors)); print('Unique anchor hashes:',meta['unique_anchor_hashes']); print('Anchor statuses:',meta['anchor_statuses']); print('Scored candidate pairs:',len(comparisons)); print('Pairs with structural similarity >=0.90:',sum(r['structural_similarity']>=.9 for r in comparisons)); print('Rejected records:',len(rejected)); print('Output:',out)

if __name__=='__main__': main()
