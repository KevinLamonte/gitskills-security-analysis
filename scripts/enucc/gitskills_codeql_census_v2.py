#!/usr/bin/env python3
"""Build a rowid-indexed contextual census plan and run bounded independent CodeQL batches.
Requires the existing gitskills_extension_scan_enucc_v2 and gitskills_codeql_diagnostic_audit
scripts beside this file for scan mode. Does not import or execute dataset source.
"""
import argparse
import csv
import hashlib
import json
import os
import random
import re
import sqlite3
import subprocess
import tempfile
import time
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

EXPECTED = {'A': 295206, 'B': 21000, 'C': 2107, 'D': 75}
# Match the earlier contextual extraction predicate, not the representative frame.
CONTEXT_FILTER = """entry_type='file' AND lower(entry_name) LIKE '%.py'
AND content IS NOT NULL AND length(content)>0 AND instr(content,char(0))=0
AND substr(entry_name,1,2) <> '._' AND instr(entry_name,'/._')=0
AND substr(entry_name,1,9) <> '__MACOSX/' AND instr(entry_name,'/__MACOSX/')=0"""
PACK = 'codeql/python-queries@1.9.2'

def need(ok, message):
    if not ok: raise ValueError(message)

def sha(path):
    with path.open('rb') as f: return hashlib.file_digest(f, 'sha256').hexdigest()

def identity(path):
    s=path.stat(); return {'path':str(path),'size':s.st_size,'mtime_ns':s.st_mtime_ns}

def ro(path):
    c=sqlite3.connect(path.resolve(strict=True).as_uri()+'?mode=ro',uri=True)
    c.execute('PRAGMA query_only=ON'); return c

def atomic_json(path,data):
    tmp=path.with_suffix(path.suffix+'.tmp'); tmp.write_text(json.dumps(data,indent=2,ensure_ascii=True),encoding='utf-8'); os.replace(tmp,path)

def metadata(c):
    return json.loads(c.execute("SELECT value FROM metadata WHERE key='experiment'").fetchone()[0])

def prepare(database,stage,plan,expected=EXPECTED,expected_verified=317385):
    database=database.resolve(strict=True); stage=stage.resolve(strict=True); plan=plan.resolve()
    tmp=plan.with_suffix('.partial'); side=plan.with_suffix('.json')
    need(not any(p.exists() for p in (plan,tmp,side)),'Plan already exists; use a new output or inspect existing results')
    si=identity(stage); di=identity(database)
    published=json.loads(stage.with_suffix('.json').read_text(encoding='utf-8'))
    stage_hash=sha(stage); need(stage_hash==published['stage_sha256'],'Stage checksum mismatch')
    with ro(stage) as s, ro(database) as d, sqlite3.connect(tmp) as o:
        sm=metadata(s)
        need((sm['database_size'],sm['database_mtime_ns'])==(di['size'],di['mtime_ns']),'Original DB differs from staging input')
        need(sm['population']==expected,'Population metadata mismatch')
        counts=dict(s.execute('SELECT reuse_group,count(*) FROM population GROUP BY reuse_group'))
        need(counts==expected,'Population counts mismatch')
        o.executescript('''CREATE TABLE contexts(id INTEGER PRIMARY KEY,repository TEXT NOT NULL,artifact_path TEXT NOT NULL,UNIQUE(repository,artifact_path));
        CREATE TABLE targets(entry_sha TEXT PRIMARY KEY,reuse_group TEXT,repositories INTEGER,source_rowid INTEGER,group_id INTEGER,entry_name TEXT,entry_size INTEGER);
        CREATE TABLE files(source_rowid INTEGER PRIMARY KEY,group_id INTEGER NOT NULL,entry_name TEXT NOT NULL,entry_sha TEXT,entry_size INTEGER);
        CREATE INDEX files_group ON files(group_id); CREATE INDEX targets_group ON targets(group_id);
        CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);''')
        locs=list(s.execute('SELECT DISTINCT repository,artifact_path FROM population WHERE source IS NOT NULL ORDER BY repository,artifact_path'))
        need(all(isinstance(r,str) and isinstance(a,str) for r,a in locs),'Missing verified representative location')
        # Deterministic pseudorandom ordering, to avoid taking the first alphabetic repositories in the pilot.
        random.Random(49).shuffle(locs)
        ids={pair:i for i,pair in enumerate(locs,1)}
        o.executemany('INSERT INTO contexts VALUES(?,?,?)',((i,r,a) for (r,a),i in ids.items()))
        rows=[]; verified=0
        for h,g,n,rid,r,a,name,size,ok in s.execute('SELECT entry_sha,reuse_group,repositories,source_rowid,repository,artifact_path,entry_name,entry_size,source IS NOT NULL FROM population ORDER BY entry_sha'):
            gid=ids[(r,a)] if ok else None
            need(not ok or (isinstance(rid,int) and isinstance(name,str) and isinstance(size,int) and size>0),'Invalid verified representative metadata')
            rows.append((h,g,n,rid,gid,name,size)); verified+=bool(ok)
        need(verified==expected_verified and verified==sm['verified_hashes'],'Verified hash count differs from expected')
        o.executemany('INSERT INTO targets VALUES(?,?,?,?,?,?,?)',rows); o.commit()
        # One sequential pass, rather than repeated full-database scans per skill context.
        buffer=[]; nfiles=0; read=0
        for rid,r,a,name,h,size in d.execute(f'SELECT _rowid_,repo_full_name,artifact_path,entry_name,entry_sha,entry_size FROM artifact_siblings WHERE {CONTEXT_FILTER} ORDER BY _rowid_'):
            read+=1; gid=ids.get((r,a))
            if gid:
                buffer.append((rid,gid,name,h,size)); nfiles+=1
            if len(buffer)>=10000:
                o.executemany('INSERT INTO files VALUES(?,?,?,?,?)',buffer); o.commit(); buffer.clear()
            if read%100000==0: print(f'Context rows read: {read:,}; planned file occurrences: {nfiles:,}',flush=True)
        o.executemany('INSERT INTO files VALUES(?,?,?,?,?)',buffer)
        missing=o.execute('''SELECT count(*) FROM targets t LEFT JOIN files f ON t.source_rowid=f.source_rowid AND t.group_id=f.group_id AND t.entry_sha=f.entry_sha AND t.entry_name=f.entry_name AND t.entry_size=f.entry_size WHERE t.group_id IS NOT NULL AND f.source_rowid IS NULL''').fetchone()[0]
        need(missing==0,f'{missing} verified representatives are missing from context plan')
        need(identity(stage)==si and identity(database)==di,'Input identity changed')
        meta=dict(database=di,stage=si,stage_sha256=stage_hash,population=counts,verified=verified,unverified=len(rows)-verified,contexts=len(locs),planned_file_occurrences=nfiles,context_filter=CONTEXT_FILTER,context_rows_read=read,missing_representatives=missing,ordering_seed=49,script_sha256=sha(Path(__file__)))
        o.execute('INSERT INTO metadata VALUES(?,?)',('experiment',json.dumps(meta))); o.commit()
    s.close(); d.close(); o.close(); os.replace(tmp,plan)
    meta['plan_sha256']=sha(plan); atomic_json(side,meta); print(json.dumps(meta,indent=2),flush=True)

def run_cmd(cmd,log,cwd):
    # Use trusted scanner, no build scripts or imports from the dataset by this driver.
    # PYTHONSAFEPATH suppresses the extractor script directory as well as CWD.
    # Restore only the trusted installed extractor directory, never a dataset path.
    tools=(Path(cmd[0]).resolve(strict=True).parent/'python'/'tools').resolve(strict=True)
    need((tools/'index.py').is_file(),'Installed CodeQL Python extractor index.py missing')
    need((tools/'python_tracer.py').is_file(),'Installed CodeQL Python tracer missing')
    env=os.environ.copy(); env['PYTHONPATH']=str(tools); env['PYTHONSAFEPATH']='1'; env['PYTHONNOUSERSITE']='1'
    with log.open('w',encoding='utf-8') as f:
        f.write(json.dumps(cmd)+'\n'); f.flush()
        result=subprocess.run(cmd,cwd=cwd,env=env,stdout=f,stderr=subprocess.STDOUT,check=False)
    need(result.returncode==0,f'CodeQL exit {result.returncode}: {log.name}')

def one_group(gid,plan,database,cli,threads,scratch,out):
    import gitskills_extension_scan_enucc_v2 as scanner
    import gitskills_codeql_diagnostic_audit as audit
    with ro(plan) as p:
        repo,artifact=p.execute('SELECT repository,artifact_path FROM contexts WHERE id=?',(gid,)).fetchone()
        files=list(p.execute('SELECT source_rowid,entry_name,entry_sha,entry_size FROM files WHERE group_id=? ORDER BY source_rowid',(gid,)))
        targets=list(p.execute('SELECT entry_sha,reuse_group,repositories,source_rowid,entry_name FROM targets WHERE group_id=? ORDER BY entry_sha',(gid,)))
    p.close(); names={x[1] for x in files}; issues=[]; findings=[]; diagnostic={}; start=time.monotonic(); verified=0
    state='source_unresolved'; prefix=f'group_{gid:07d}'
    with tempfile.TemporaryDirectory(prefix=prefix+'_',dir=scratch) as tmp:
        work=Path(tmp); source=work/'source'; source.mkdir(); db=work/'db'; report=work/'results.sarif'
        try:
            need(len({n.casefold() for n in names})==len(files),'Duplicate or case-colliding source paths')
            need(bool(files),'No planned files')
            with ro(database) as original:
                for rid,name,h,size in files:
                    try:
                        row=original.execute('SELECT repo_full_name,artifact_path,entry_name,entry_sha,entry_size,content FROM artifact_siblings WHERE _rowid_=?',(rid,)).fetchone()
                        need(row is not None and tuple(row[:5])==(repo,artifact,name,h,size),'Source metadata mismatch')
                        data=row[5].encode('utf-8') if isinstance(row[5],str) else row[5]
                        need(isinstance(data,bytes) and len(data)==size and scanner.blob_sha(data)==h,'Git blob or byte-size mismatch')
                        dest=scanner.safe_path(source,name); dest.parent.mkdir(parents=True,exist_ok=True)
                        with dest.open('xb') as f:f.write(data)
                        verified+=1
                    except (ValueError,TypeError,OSError,UnicodeError) as e: issues.append({'file':name,'error':str(e)})
            original.close()
            need(not issues and verified==len(files),'Incomplete context source; scan not attempted')
            state='scanner_unresolved'
            run_cmd([cli,'database','create',str(db),'--language=python',f'--source-root={source}','--build-mode=none',f'--threads={threads}'],work/'create.log',work)
            run_cmd([cli,'database','analyze',str(db),PACK,'--format=sarif-latest',f'--output={report}',f'--threads={threads}'],work/'analyze.log',work)
            for _,name,h,size in files:
                data=scanner.safe_path(source,name).read_bytes(); need(len(data)==size and scanner.blob_sha(data)==h,'Source changed during scan')
            doc=json.loads(report.read_text(encoding='utf-8-sig')); diag=audit.inspect(doc,source,names)
            diagnostic=dict(complete=diag['complete'],extracted=len(diag['extracted']),expected=len(diag['expected']),issues={n:sorted(v) for n,v in diag['issues'].items()},unmapped=diag['unmapped'],notifications=dict(diag['counters']))
            by_name={n.casefold():n for n in names}; unmapped=0
            for ri,run in enumerate(doc['runs']):
                for ai,r in enumerate(run.get('results',[])):
                    loc=(r.get('locations') or [{}])[0].get('physicalLocation',{})
                    name=scanner.map_location(loc.get('artifactLocation',{}),run,source,by_name)
                    unmapped+=name is None
                    findings.append(dict(file=name,rule=r.get('ruleId'),line=loc.get('region',{}).get('startLine'),run=ri,result=ai))
            coverage=re.findall(r'CodeQL scanned (\d+) out of (\d+) Python files',(work/'analyze.log').read_text(errors='replace'))
            diagnostic['log_coverage']=coverage; diagnostic['unmapped_alerts']=unmapped
            good=diag['complete'] and not diag['issues'] and not unmapped and coverage==[(str(len(files)),str(len(files)))]
            state='resolved' if good else 'diagnostic_unresolved'
        except Exception as e: issues.append({'file':None,'error':str(e)})
        counts=Counter(x['file'] for x in findings if x['file'] is not None)
        target_results=[dict(entry_sha=h,reuse_group=s,repositories=n,source_rowid=rid,entry_name=name,alerts=counts[name],status=('flagged' if counts[name] else 'no_mapped_alert') if state=='resolved' else ('flagged_context_unresolved' if counts[name] else 'unresolved')) for h,s,n,rid,name in targets]
        summary=dict(group_id=gid,repository=repo,artifact_path=artifact,state=state,expected_files=len(files),verified_files=verified,alerts=len(findings),elapsed_seconds=round(time.monotonic()-start,3),issues=issues,diagnostic=diagnostic,targets=target_results,findings=findings)
        # Preserve raw scanner evidence but not extracted code or intermediate databases.
        z=out/(prefix+'.zip'); ztmp=z.with_suffix('.zip.tmp')
        with zipfile.ZipFile(ztmp,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as f:
            for name in ('create.log','analyze.log','results.sarif'):
                if (work/name).is_file(): f.write(work/name,name)
            f.writestr('summary.json',json.dumps(summary,ensure_ascii=True,indent=2))
        os.replace(ztmp,z)
    return summary

def scan(plan,output,scratch,cli,workers,threads,start,count):
    import gitskills_extension_scan_enucc_v2 as scanner
    import gitskills_codeql_diagnostic_audit as audit
    plan=plan.resolve(strict=True); scratch=scratch.resolve(strict=True); output=output.resolve(); cli=str(cli.resolve(strict=True))
    external=json.loads(plan.with_suffix('.json').read_text(encoding='utf-8')); ph=sha(plan); need(ph==external['plan_sha256'],'Plan checksum mismatch')
    with ro(plan) as p: meta=metadata(p)
    p.close(); database=Path(meta['database']['path']); need(identity(database)==meta['database'],'Database identity changed')
    need(start>=1 and count>=1 and start+count-1<=meta['contexts'],'Invalid context range')
    version=subprocess.check_output([cli,'version'],text=True); need(scanner.version_ok(version),'CodeQL version mismatch')
    allocated=os.environ.get('SLURM_CPUS_PER_TASK'); need(not allocated or workers*threads<=int(allocated),'Requested concurrency exceeds allocated cores')
    output.mkdir(parents=True,exist_ok=True)
    config=dict(plan_sha256=ph,database=meta['database'],script_sha256=sha(Path(__file__)),scanner_sha256=sha(Path(scanner.__file__)),audit_sha256=sha(Path(audit.__file__)),codeql_version=version,query_pack=PACK,build_mode='none',workers=workers,threads=threads,start=start,count=count)
    lock=output/'run.lock'
    with lock.open('x') as f: f.write(str(os.getpid()))
    try:
        ep=output/'experiment.json'
        if ep.exists(): need(json.loads(ep.read_text())==config,'Existing experiment configuration differs')
        else: atomic_json(ep,config)
        gids=list(range(start,start+count)); summaries={}; elapsed=time.monotonic()
        for gid in gids:
            z=output/f'group_{gid:07d}.zip'
            if z.exists():
                with zipfile.ZipFile(z) as f:
                    need(f.testzip() is None,'Corrupt evidence archive'); s=json.loads(f.read('summary.json')); need(s['group_id']==gid,'Wrong checkpoint ID'); summaries[gid]=s
        pending=[g for g in gids if g not in summaries]
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for s in ex.map(lambda g:one_group(g,plan,database,cli,threads,scratch,output),pending):
                summaries[s['group_id']]=s
                print(f"{len(summaries)}/{count} | group {s['group_id']} | {s['state']} | {s['verified_files']}/{s['expected_files']} source files | {s['alerts']} alerts",flush=True)
        targets=[t for g in gids for t in summaries[g]['targets']]
        with (output/'target_summary.csv').open('w',newline='',encoding='utf-8') as f:
            w=csv.DictWriter(f,fieldnames=list(targets[0])); w.writeheader(); w.writerows(targets)
        result=dict(context_range=[start,start+count-1],contexts=len(summaries),context_status=dict(Counter(s['state'] for s in summaries.values())),targets=len(targets),target_status=dict(Counter(t['status'] for t in targets)),file_occurrences=sum(s['expected_files'] for s in summaries.values()),verified_file_occurrences=sum(s['verified_files'] for s in summaries.values()),all_mapped_and_unmapped_alerts=sum(s['alerts'] for s in summaries.values()),elapsed_seconds_this_invocation=round(time.monotonic()-elapsed,3),target_summary_sha256=sha(output/'target_summary.csv'),note='Bounded contextual scan, not a random hash sample. Unresolved contexts are not negative outcomes. Source selection is first verified rowid; original sample may have used other locations.')
        atomic_json(output/'summary.json',result); print(json.dumps(result,indent=2),flush=True)
    finally: lock.unlink()

def smoke(output,scratch,cli,threads):
    """Validate the scanner environment on an original, harmless synthetic file."""
    import gitskills_codeql_diagnostic_audit as audit
    import gitskills_extension_scan_enucc_v2 as scanner
    cli=str(cli.resolve(strict=True)); scratch=scratch.resolve(strict=True)
    output=output.resolve(); output.mkdir(parents=True,exist_ok=False)
    version=subprocess.check_output([cli,'version'],text=True)
    need(scanner.version_ok(version),'CodeQL version mismatch')
    with tempfile.TemporaryDirectory(prefix='codeql_smoke_',dir=scratch) as tmp:
        work=Path(tmp); source=work/'source'; source.mkdir(); db=work/'db'
        fixture=source/'hello.py'; data=b'def add(a, b):\n    return a + b\n'; fixture.write_bytes(data)
        report=output/'results.sarif'
        run_cmd([cli,'database','create',str(db),'--language=python',f'--source-root={source}','--build-mode=none',f'--threads={threads}'],output/'create.log',work)
        run_cmd([cli,'database','analyze',str(db),PACK,'--format=sarif-latest',f'--output={report}',f'--threads={threads}'],output/'analyze.log',work)
        diag=audit.inspect(json.loads(report.read_text(encoding='utf-8-sig')),source,{'hello.py'})
        coverage=re.findall(r'CodeQL scanned (\d+) out of (\d+) Python files',(output/'analyze.log').read_text(errors='replace'))
        good=diag['complete'] and not diag['issues'] and coverage==[('1','1')] and fixture.read_bytes()==data
        summary=dict(passed=good,extracted=len(diag['extracted']),expected=len(diag['expected']),coverage=coverage,issues={k:sorted(v) for k,v in diag['issues'].items()},unmapped=diag['unmapped'],version=version,pack=PACK,script_sha256=sha(Path(__file__)),sarif_sha256=sha(report))
        atomic_json(output/'summary.json',summary); print(json.dumps(summary,indent=2),flush=True)
        need(good,'Smoke test failed validation')

def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='mode',required=True)
    a=sub.add_parser('plan'); a.add_argument('--database',type=Path,required=True); a.add_argument('--stage',type=Path,required=True); a.add_argument('--output',type=Path,required=True)
    b=sub.add_parser('scan'); b.add_argument('--plan',type=Path,required=True); b.add_argument('--output',type=Path,required=True); b.add_argument('--scratch',type=Path,required=True); b.add_argument('--codeql',type=Path,required=True); b.add_argument('--start',type=int,default=1); b.add_argument('--count',type=int,default=32); b.add_argument('--workers',type=int,default=4); b.add_argument('--threads',type=int,default=2)
    c=sub.add_parser('smoke'); c.add_argument('--output',type=Path,required=True); c.add_argument('--scratch',type=Path,required=True); c.add_argument('--codeql',type=Path,required=True); c.add_argument('--threads',type=int,default=2)
    x=p.parse_args()
    if x.mode=='smoke':
        need(x.threads>0,'Invalid threads'); smoke(x.output,x.scratch,x.codeql,x.threads)
    elif x.mode=='plan': prepare(x.database,x.stage,x.output)
    else:
        need(x.workers>0 and x.threads>0,'Invalid concurrency'); scan(x.plan,x.output,x.scratch,x.codeql,x.workers,x.threads,x.start,x.count)
if __name__=='__main__': main()
