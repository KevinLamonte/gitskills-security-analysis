"""Read-only GitSkills Python/CodeQL feasibility pilot. Python 3.10+."""
import argparse, csv, hashlib, json, os, random, re, sqlite3, subprocess, time
from pathlib import Path, PurePosixPath
from datetime import datetime, timezone

FILTER = """entry_type='file' AND lower(entry_name) LIKE '%.py'
AND content IS NOT NULL AND length(content)>0 AND instr(content,char(0))=0
AND substr(entry_name,1,2) <> '._' AND instr(entry_name,'/._')=0
AND substr(entry_name,1,9) <> '__MACOSX/' AND instr(entry_name,'/__MACOSX/')=0"""
PACK = 'codeql/python-queries@1.9.2'

def save_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=True), encoding='utf-8')

def safe_path(root, name):
    parts = name.split('/')
    if any(not p or p in ('.','..') or re.search(r'[\\<>:"|?*\x00-\x1f]',p) or p.endswith((' ','.')) or re.match(r'^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)',p,re.I) for p in parts):
        raise ValueError('unsafe or Windows-incompatible path')
    target = root.joinpath(*parts)
    if not target.resolve().is_relative_to(root.resolve()):
        raise ValueError('path escapes source root')
    return target

def run_command(cmd, log, cwd):
    start = time.perf_counter()
    with log.open('w', encoding='utf-8') as f:
        f.write(json.dumps(cmd)+'\n'); f.flush()
        result = subprocess.run(cmd, cwd=cwd, stdout=f, stderr=subprocess.STDOUT, check=False)
    return result.returncode, round(time.perf_counter()-start,3)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--database', type=Path)
    p.add_argument('--workspace', type=Path, default=Path(r'E:\GitSkillsResearch'))
    p.add_argument('--codeql', type=Path, default=Path(r'E:\Tools\codeql\codeql.exe'))
    p.add_argument('--sample-size', type=int, default=10)
    p.add_argument('--seed', type=int, default=42)
    p.add_argument('--threads', type=int, default=2)
    a=p.parse_args()
    if a.sample_size < 1 or a.threads < 1: p.error('sample-size and threads must be positive')
    if a.database is None:
        matches=[x for x in Path('E:/').glob('agent_skills_release*') if x.is_file() and not x.name.endswith(('-wal','-shm','-journal'))]
        if len(matches)!=1: p.error('Specify --database with the exact SQLite filename')
        a.database=matches[0]
    db=a.database.resolve(strict=True); cli=str(a.codeql.resolve(strict=True)); workspace=a.workspace.resolve()
    workspace.mkdir(parents=True,exist_ok=True)
    run=workspace/('pilot_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')); run.mkdir()
    print('Run folder:',run,flush=True)
    version=subprocess.check_output([cli,'version'],text=True)
    if '2.27.6' not in version: raise SystemExit('Expected CodeQL 2.27.6; check version before proceeding')
    with sqlite3.connect(db.as_uri()+'?mode=ro',uri=True) as con:
        con.execute('PRAGMA query_only=ON'); con.execute('BEGIN')
        rng=random.Random(a.seed); sample=[]; population=0
        print('Enumerating eligible skill locations...',flush=True)
        for pair in con.execute(f'SELECT DISTINCT repo_full_name,artifact_path FROM artifact_siblings WHERE {FILTER} ORDER BY repo_full_name,artifact_path'):
            population+=1
            if len(sample)<a.sample_size: sample.append(pair)
            else:
                j=rng.randrange(population)
                if j<a.sample_size: sample[j]=pair
        if len(sample)!=a.sample_size: raise SystemExit('Insufficient eligible skill locations')
        sample.sort()
        save_json(run/'experiment.json',dict(database=str(db),database_size=db.stat().st_size,database_mtime_ns=db.stat().st_mtime_ns,codeql_version=version,query_pack=PACK,seed=a.seed,threads=a.threads,filter=FILTER,population=population,selection='seeded reservoir sample over ordered distinct skill locations',sample=sample))
        fields=['case','repository','artifact_path','eligible_files','written_files','skipped_files','hash_mismatches','create_seconds','analyze_seconds','status','alerts','error']
        with (run/'summary.csv').open('w',newline='',encoding='utf-8-sig') as sf, (run/'findings.csv').open('w',newline='',encoding='utf-8-sig') as ff:
            summary=csv.DictWriter(sf,fieldnames=fields); summary.writeheader()
            findings=csv.writer(ff); findings.writerow(['case','repository','artifact_path','rule_id','uri','start_line','message'])
            for i,(repo,artifact) in enumerate(sample,1):
                case=f'case_{i:03}'; folder=run/case; source=folder/'source'; source.mkdir(parents=True)
                row=dict(case=case,repository=repo,artifact_path=artifact,eligible_files=0,written_files=0,skipped_files=0,hash_mismatches=0,status='failed'); manifest=[]; seen=set()
                print(f'[{i}/{len(sample)}] {repo} {artifact}',flush=True)
                try:
                    for name,sha,size,content in con.execute(f'SELECT entry_name,entry_sha,entry_size,content FROM artifact_siblings WHERE repo_full_name=? AND artifact_path=? AND {FILTER} ORDER BY entry_name',(repo,artifact)):
                        row['eligible_files']+=1; item=dict(entry_name=name,entry_sha=sha,entry_size=size)
                        try:
                            target=safe_path(source,name); key=str(target).casefold()
                            if key in seen: raise ValueError('case-insensitive path collision')
                            seen.add(key); data=content.encode('utf-8'); item['export_sha256']=hashlib.sha256(data).hexdigest(); item['export_bytes']=len(data)
                            blob_sha=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest(); item['computed_git_blob_sha1']=blob_sha
                            item['git_sha_match']=blob_sha==sha if sha and re.fullmatch('[0-9a-fA-F]{40}',sha) else None
                            if item['git_sha_match'] is False: row['hash_mismatches']+=1
                            target.parent.mkdir(parents=True,exist_ok=True); target.write_bytes(data); row['written_files']+=1; item['status']='written'
                        except (OSError,ValueError,UnicodeError) as e:
                            row['skipped_files']+=1; item.update(status='skipped',error=str(e))
                        manifest.append(item)
                    save_json(folder/'manifest.json',manifest)
                    if not row['written_files']: raise RuntimeError('No source files exported')
                    database=folder/'db'; report=folder/'results.sarif'
                    rc,row['create_seconds']=run_command([cli,'database','create',str(database),'--language=python',f'--source-root={source}','--build-mode=none',f'--threads={a.threads}'],folder/'create.log',folder)
                    if rc: raise RuntimeError(f'CodeQL database create exit {rc}')
                    rc,row['analyze_seconds']=run_command([cli,'database','analyze',str(database),PACK,'--format=sarif-latest',f'--output={report}',f'--threads={a.threads}'],folder/'analyze.log',folder)
                    if rc: raise RuntimeError(f'CodeQL database analyze exit {rc}')
                    sarif=json.loads(report.read_text(encoding='utf-8-sig')); runs=sarif['runs'];
                    if not runs: raise RuntimeError('SARIF contains no runs')
                    alerts=[r for sr in runs for r in sr.get('results',[])]
                    for r in alerts:
                        loc=(r.get('locations') or [{}])[0].get('physicalLocation',{})
                        findings.writerow([case,repo,artifact,r.get('ruleId'),loc.get('artifactLocation',{}).get('uri'),loc.get('region',{}).get('startLine'),r.get('message',{}).get('text')])
                    row.update(status='completed_with_export_skips' if row['skipped_files'] else 'completed',alerts=len(alerts))
                except Exception as e:
                    row['error']=str(e)
                summary.writerow(row); sf.flush(); ff.flush()
                print('  ',row['status'],'alerts:',row.get('alerts','not measured'),row.get('error',''),flush=True)
    print('Finished. Review summary.csv, findings.csv and individual logs in',run)

if __name__=='__main__': main()
