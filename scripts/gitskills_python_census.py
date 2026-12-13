"""GitSkills full eligible Python hash census using Bandit 1.9.4.
prepare: create a portable SQLite snapshot of one verified source per hash.
scan: static analysis in bounded temporary batches; never execute dataset code.
"""
import argparse
import csv
import gzip
import hashlib
import importlib.metadata
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

VERSION = '1.9.4'
EXPECTED = {'A': 295206, 'B': 21000, 'C': 2107, 'D': 75}
FILTER = """entry_type = 'file'
AND LOWER(entry_name) LIKE '%.py'
AND entry_sha IS NOT NULL AND TRIM(entry_sha) != ''
AND content_fetched = 1
AND content IS NOT NULL AND LENGTH(content) > 0
AND entry_size > 0
AND INSTR(entry_name, '__MACOSX') = 0
AND entry_name NOT GLOB '._*'
AND entry_name NOT GLOB '*/._*'
AND INSTR(content, CHAR(0)) = 0"""
FRAME_SQL = f'''SELECT entry_sha, COUNT(*), COUNT(DISTINCT repo_full_name)
FROM artifact_siblings WHERE {FILTER} GROUP BY entry_sha ORDER BY entry_sha'''
SOURCE_SQL = f'''SELECT _rowid_, entry_sha, repo_full_name, artifact_path,
entry_name, entry_size, content FROM artifact_siblings WHERE {FILTER} ORDER BY _rowid_'''


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def ro(path):
    con = sqlite3.connect(path.resolve(strict=True).as_uri() + '?mode=ro', uri=True)
    con.execute('PRAGMA query_only=ON')
    return con


def blob_sha(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest()


def stratum(n):
    require(n > 0, 'Invalid repository count')
    return 'A' if n == 1 else 'B' if n <= 10 else 'C' if n <= 100 else 'D'


def atomic_json(path, obj):
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=True), encoding='utf-8')
    os.replace(tmp, path)


def prepare(database, out, expected=EXPECTED):
    database = database.resolve(strict=True); out = out.resolve()
    tmp = out.with_suffix(out.suffix + '.partial')
    require(not out.exists() and not tmp.exists(), 'Output or partial staging DB already exists; use a new name')
    out.parent.mkdir(parents=True, exist_ok=True)
    st = database.stat()
    print('Rebuilding original eligible hash population...', flush=True)
    with ro(database) as src, sqlite3.connect(tmp) as dst:
        src.execute('BEGIN')
        dst.executescript('''CREATE TABLE population (
            entry_sha TEXT PRIMARY KEY, occurrences INTEGER NOT NULL, repositories INTEGER NOT NULL,
            reuse_group TEXT NOT NULL, source BLOB, source_rowid INTEGER,
            repository TEXT, artifact_path TEXT, entry_name TEXT, entry_size INTEGER,
            rejected_candidates INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE rejected (source_rowid INTEGER, entry_sha TEXT, repository TEXT,
            artifact_path TEXT, entry_name TEXT, recorded_size INTEGER, actual_size INTEGER,
            actual_sha TEXT, reason TEXT);''')
        frame = []
        for sha, occ, repos in src.execute(FRAME_SQL):
            require(isinstance(sha, str) and re.fullmatch('[0-9a-f]{40}', sha), f'Unexpected hash: {sha}')
            frame.append((sha, occ, repos, stratum(repos)))
        counts = dict(Counter(r[3] for r in frame))
        require(counts == expected, f'Population mismatch: {counts}; expected {expected}')
        dst.executemany('INSERT INTO population(entry_sha,occurrences,repositories,reuse_group) VALUES(?,?,?,?)', frame)
        dst.commit()
        population = {r[0] for r in frame}; verified = set(); rejected = 0; read = 0
        print('Population verified:', counts, flush=True)
        print('Selecting first byte-size and Git-blob-verified source by SQLite rowid...', flush=True)
        for rid, sha, repo, artifact, name, size, content in src.execute(SOURCE_SQL):
            read += 1
            require(sha in population, 'Source query returned unexpected hash')
            if sha not in verified:
                actual = None; data = None
                try:
                    data = content.encode('utf-8') if isinstance(content, str) else content
                    require(isinstance(data, bytes), 'Unexpected source type')
                    actual = blob_sha(data)
                    require(len(data) == size and actual == sha, 'Git blob or byte-size mismatch')
                except (ValueError, UnicodeError) as exc:
                    rejected += 1
                    dst.execute('INSERT INTO rejected VALUES(?,?,?,?,?,?,?,?,?)', (rid, sha, repo, artifact, name, size, len(data) if isinstance(data,bytes) else None, actual, str(exc)))
                    dst.execute('UPDATE population SET rejected_candidates=rejected_candidates+1 WHERE entry_sha=?', (sha,))
                else:
                    dst.execute('UPDATE population SET source=?, source_rowid=?, repository=?, artifact_path=?, entry_name=?, entry_size=? WHERE entry_sha=?', (data,rid,repo,artifact,name,size,sha))
                    verified.add(sha)
            if read % 5000 == 0:
                dst.commit()
            if read % 50000 == 0:
                print(f'Read {read:,} eligible occurrences | verified {len(verified):,}/{len(population):,} hashes', flush=True)
        require(read == sum(r[1] for r in frame), 'Occurrence counts do not reconcile')
        require((database.stat().st_size, database.stat().st_mtime_ns) == (st.st_size,st.st_mtime_ns), 'Input database changed')
        meta = dict(database=str(database),database_size=st.st_size,database_mtime_ns=st.st_mtime_ns,
                    population=counts,eligible_occurrences=read,verified_hashes=len(verified),
                    unverified_hashes=len(population)-len(verified),rejected_candidate_attempts=rejected,
                    filter=FILTER,frame_sql=FRAME_SQL,source_sql=SOURCE_SQL,
                    source_selection='first valid source by SQLite rowid; no replacement hashes',
                    script_sha256=digest(Path(__file__)),python=sys.version,sqlite=sqlite3.sqlite_version,
                    created=datetime.now(timezone.utc).isoformat())
        dst.execute('INSERT INTO metadata VALUES(?,?)', ('experiment',json.dumps(meta)))
        dst.commit()
    # sqlite connection context managers commit but do not close automatically.
    src.close(); dst.close()
    os.replace(tmp, out)
    checksum=digest(out)
    atomic_json(out.with_suffix('.json'),dict(**meta,stage_sha256=checksum,stage_bytes=out.stat().st_size))
    print(f'Prepared: {out}\nVerified: {len(verified):,} | unavailable: {len(population)-len(verified):,}\nSize: {out.stat().st_size:,} bytes\nSHA256: {checksum}',flush=True)


def report_rows(report, hashes):
    def mapped(filename):
        # Bandit receives generated, safe filenames only; never trust repository paths.
        name = Path(filename.replace('\\','/')).name
        require(name.endswith('.py') and name[:-3] in hashes, f'Unexpected report filename: {filename}')
        return name[:-3]
    require(isinstance(report.get('metrics'),dict) and isinstance(report.get('results'),list) and isinstance(report.get('errors'),list),'Invalid Bandit JSON')
    errors = {mapped(x['filename']):str(x.get('reason','unknown')) for x in report['errors']}
    metrics = {mapped(k):v for k,v in report['metrics'].items() if k!='_totals'}
    issues = defaultdict(list)
    for x in report['results']:
        issues[mapped(x['filename'])].append(x)
    outcomes = []; alerts = []
    for sha in sorted(hashes):
        found=issues[sha]
        if sha in errors:
            status='scan_error'; reason=errors[sha]
        elif sha not in metrics:
            status='coverage_unknown'; reason='No per-file metrics or explicit error'
        else:
            m=metrics[sha]
            require(sum(int(m.get('SEVERITY.'+k,0)) for k in ('LOW','MEDIUM','HIGH','UNDEFINED'))==len(found),f'Alert count mismatch for {sha}')
            status='flagged' if found else 'no_alert'; reason=''
        outcomes.append((sha,status,len(found),sum(x.get('issue_severity')=='HIGH' for x in found),
                         sum(x.get('issue_severity')=='HIGH' and x.get('issue_confidence')=='HIGH' for x in found),reason))
        for x in found:
            alerts.append((sha,x['test_id'],x.get('test_name',''),x.get('issue_severity',''),x.get('issue_confidence',''),
                           x.get('line_number'),(x.get('issue_cwe') or {}).get('id'),x.get('issue_text',''),json.dumps(x,ensure_ascii=True)))
    return outcomes, alerts


def scan_batch_once(batch_id, rows, evidence, scratch):
    hashes = {r[0] for r in rows}
    with tempfile.TemporaryDirectory(prefix='gitskills_bandit_',dir=scratch) as tmp:
        base = Path(tmp); source=base/'source'; source.mkdir()
        for sha, data in rows:
            require(blob_sha(data)==sha,f'Staged source integrity mismatch {sha}')
            (source/(sha+'.py')).write_bytes(data)
        report=base/'report.json'
        cmd=[sys.executable,'-I','-m','bandit','-r','source','-f','json','-o',str(report),'--ignore-nosec','--exit-zero','-q']
        completed=subprocess.run(cmd,cwd=base,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=1800,check=False)
        log=completed.stdout.decode('utf-8',errors='replace')
        (evidence/f'{batch_id}.log').write_text(json.dumps(cmd)+'\n'+log,encoding='utf-8')
        require(completed.returncode==0 and report.is_file(),f'Bandit invocation failed: {batch_id}')
        with gzip.open(evidence/f'{batch_id}.json.gz','wb') as z:
            z.write(report.read_bytes())
        # Bandit can catch plugin exceptions internally. Fail closed on error logs.
        if re.search(r'\b(?:ERROR|CRITICAL)\b|Traceback \(most recent call last\)',log):
            raise InternalScanError(f'Bandit emitted an internal error in {batch_id}')
        outcomes,alerts=report_rows(json.loads(report.read_text(encoding='utf-8')),hashes)
        return outcomes,alerts


class InternalScanError(Exception):
    pass


def scan_batch(batch_id, rows, evidence, scratch):
    try:
        return scan_batch_once(batch_id, rows, evidence, scratch)
    except (InternalScanError, subprocess.TimeoutExpired) as exc:
        # Retry smaller batches to isolate an internal plugin error or timeout.
        # Preserve failed-batch logs and JSON reports; never mark failure as negative.
        (evidence/f'{batch_id}.failure.txt').write_text(str(exc),encoding='utf-8')
        if len(rows)==1:
            return [(rows[0][0],'scan_error',0,0,0,str(exc))], []
        mid=len(rows)//2
        left=scan_batch(batch_id+'a',rows[:mid],evidence,scratch)
        right=scan_batch(batch_id+'b',rows[mid:],evidence,scratch)
        return left[0]+right[0],left[1]+right[1]


def preflight(evidence,scratch):
    samples=[b'print("hello")\n', b'import subprocess\nsubprocess.call("echo hello", shell=True)\n']
    rows=[(blob_sha(x),x) for x in samples]
    result,_=scan_batch_once('preflight',rows,evidence,scratch)
    status={r[0]:r[1] for r in result}
    require(status=={rows[0][0]:'no_alert',rows[1][0]:'flagged'},f'Bandit preflight did not reproduce expected results: {status}')
    print('Bandit preflight passed',flush=True)


def scan(stage,out,workers,batch_size,max_batches,scratch):
    require(importlib.metadata.version('bandit')==VERSION,f'Install bandit=={VERSION} first')
    stage=stage.resolve(strict=True); out=out.resolve(); out.mkdir(parents=True,exist_ok=True)
    evidence=out/'evidence'; evidence.mkdir(exist_ok=True)
    lock=out/'scan.lock'
    try:
        with lock.open('x') as f: f.write(str(os.getpid()))
    except FileExistsError:
        raise SystemExit('Scan lock exists; do not run two jobs against this output. Verify prior job ended before removing stale lock.')
    try:
        scan_locked(stage,out,workers,batch_size,max_batches,scratch,evidence)
    finally:
        lock.unlink(missing_ok=True)


def scan_locked(stage,out,workers,batch_size,max_batches,scratch,evidence):
    stage_hash=digest(stage)
    with ro(stage) as src, sqlite3.connect((out/'results.sqlite').as_uri()+'?mode=rwc',uri=True) as dst:
        meta=json.loads(src.execute("SELECT value FROM metadata WHERE key='experiment'").fetchone()[0])
        counts=dict(src.execute('SELECT reuse_group,COUNT(*) FROM population GROUP BY reuse_group'))
        require(counts==EXPECTED and counts==meta['population'],'Staged population mismatch')
        config=dict(stage_sha256=stage_hash,stage_metadata=meta,bandit=VERSION,python=sys.version,
                    packages=sorted((d.metadata.get('Name',''),d.version) for d in importlib.metadata.distributions()),
                    script_sha256=digest(Path(__file__)),batch_size=batch_size,
                    options=['--ignore-nosec','--exit-zero','all default tests; no severity/confidence filtering'],
                    source_unit='one verified byte-identical file per eligible hash; no inter-file context')
        cfg=out/'experiment.json'; normalized=json.loads(json.dumps(config))
        if cfg.exists(): require(json.loads(cfg.read_text(encoding='utf-8'))==normalized,'Resume configuration differs')
        else: atomic_json(cfg,normalized)
        dst.executescript('''CREATE TABLE IF NOT EXISTS outcomes(entry_sha TEXT PRIMARY KEY,status TEXT,alerts INTEGER,high_severity INTEGER,high_high INTEGER,error TEXT);
            CREATE TABLE IF NOT EXISTS alerts(entry_sha TEXT,test_id TEXT,test_name TEXT,severity TEXT,confidence TEXT,line INTEGER,cwe INTEGER,message TEXT,raw_json TEXT);''')
        dst.commit()
        preflight(evidence,scratch)
        done={r[0] for r in dst.execute('SELECT entry_sha FROM outcomes')}
        missing=[(sha,'unverified_source',0,0,0,'No source met size and Git hash checks') for (sha,) in src.execute('SELECT entry_sha FROM population WHERE source IS NULL') if sha not in done]
        dst.executemany('INSERT INTO outcomes VALUES(?,?,?,?,?,?)',missing); dst.commit(); done.update(x[0] for x in missing)
        todo=[sha for (sha,) in src.execute('SELECT entry_sha FROM population WHERE source IS NOT NULL ORDER BY entry_sha') if sha not in done]
        batches=[todo[i:i+batch_size] for i in range(0,len(todo),batch_size)]
        if max_batches: batches=batches[:max_batches]
        total=sum(counts.values()); start=time.monotonic()
        print(f'Already recorded: {len(done):,}/{total:,} | batches scheduled: {len(batches):,}',flush=True)
        def load(hashes):
            return [(h,src.execute('SELECT source FROM population WHERE entry_sha=?',(h,)).fetchone()[0]) for h in hashes]
        # Bounded parallelism keeps only workers * batch_size staged files active.
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for offset in range(0,len(batches),workers):
                jobs=[]
                for b in batches[offset:offset+workers]:
                    bid=hashlib.sha256(('\n'.join(b)).encode()).hexdigest()[:24]
                    jobs.append(pool.submit(scan_batch,bid,load(b),evidence,scratch))
                for job in jobs:
                    outcomes,alerts=job.result()
                    with dst:
                        dst.executemany('INSERT INTO outcomes VALUES(?,?,?,?,?,?)',outcomes)
                        dst.executemany('INSERT INTO alerts VALUES(?,?,?,?,?,?,?,?,?)',alerts)
                    done.update(r[0] for r in outcomes)
                c=dict(dst.execute('SELECT status,COUNT(*) FROM outcomes GROUP BY status'))
                print(f'{len(done):,}/{total:,} recorded | flagged={c.get("flagged",0):,} | no alert={c.get("no_alert",0):,} | unresolved={len(done)-c.get("flagged",0)-c.get("no_alert",0):,} | elapsed={time.monotonic()-start:.0f}s',flush=True)
        # Attach the immutable stage read-only for the final full-population export.
        dst.execute('ATTACH DATABASE ? AS stage',(stage.as_uri()+'?mode=ro',))
        join='FROM stage.population p LEFT JOIN outcomes o ON p.entry_sha=o.entry_sha'
        file_sql='SELECT p.entry_sha,p.reuse_group,p.occurrences,p.repositories,p.repository,p.artifact_path,p.entry_name,p.entry_size,p.rejected_candidates,COALESCE(o.status,\'pending\') AS status,o.alerts,o.high_severity,o.high_high,o.error '+join+' ORDER BY p.entry_sha'
        export(dst,file_sql,out/'files.csv.gz')
        export(dst,'SELECT a.entry_sha,a.test_id,a.test_name,a.severity,a.confidence,a.line,a.cwe,a.message,o.status AS file_status FROM alerts a JOIN outcomes o ON a.entry_sha=o.entry_sha ORDER BY a.entry_sha,a.test_id,a.line',out/'alerts.csv.gz')
        export(dst,"SELECT a.test_id,a.test_name,a.severity,a.confidence,COUNT(*) AS alerts,COUNT(DISTINCT a.entry_sha) AS hashes FROM alerts a JOIN outcomes o ON a.entry_sha=o.entry_sha WHERE o.status='flagged' GROUP BY 1,2,3,4 ORDER BY alerts DESC",out/'rule_summary.csv')
        export(dst,"SELECT p.reuse_group,COALESCE(o.status,'pending') AS status,COUNT(*) AS hashes,COALESCE(SUM(o.alerts),0) AS alerts "+join+' GROUP BY 1,2 ORDER BY 1,2',out/'stratum_summary.csv')
        status=dict(dst.execute("SELECT COALESCE(o.status,'pending'),COUNT(*) "+join+' GROUP BY 1'))
        resolved=status.get('flagged',0)+status.get('no_alert',0)
        result=dict(population=total,status=status,resolved=resolved,flagged=status.get('flagged',0),
                    alert_rate_resolved=status.get('flagged',0)/resolved if resolved else None,
                    total_alerts=dst.execute('SELECT COUNT(*) FROM alerts').fetchone()[0],
                    alerts_in_resolved_files=dst.execute("SELECT COALESCE(SUM(alerts),0) FROM outcomes WHERE status IN ('flagged','no_alert')").fetchone()[0],
                    output_sha256={n:digest(out/n) for n in ('files.csv.gz','alerts.csv.gz','rule_summary.csv','stratum_summary.csv')},
                    complete=status.get('pending',0)==0,stage_sha256=stage_hash,
                    note='Alert prevalence, not confirmed vulnerabilities. Non-resolved files are not negative outcomes.')
        atomic_json(out/'summary.json',result)
        print(json.dumps(result,indent=2),flush=True)
    src.close(); dst.close()


def export(con,sql,path):
    cur=con.execute(sql); tmp=path.with_suffix(path.suffix+'.tmp')
    opener=gzip.open if path.suffix=='.gz' else open
    with opener(tmp,'wt',encoding='utf-8',newline='') as f:
        w=csv.writer(f); w.writerow([d[0] for d in cur.description]); w.writerows(cur)
    os.replace(tmp,path)


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='mode',required=True)
    a=sub.add_parser('prepare'); a.add_argument('--database',type=Path,required=True); a.add_argument('--output',type=Path,required=True)
    b=sub.add_parser('scan'); b.add_argument('--stage',type=Path,required=True); b.add_argument('--output',type=Path,required=True)
    b.add_argument('--workers',type=int,default=4); b.add_argument('--batch-size',type=int,default=250); b.add_argument('--max-batches',type=int); b.add_argument('--scratch',type=Path)
    args=p.parse_args()
    if args.mode=='prepare': prepare(args.database,args.output)
    else:
        require(args.workers>0 and args.batch_size>0 and (args.max_batches is None or args.max_batches>0),'Invalid batch settings')
        if args.scratch: require(args.scratch.is_dir(),'Scratch directory does not exist')
        scan(args.stage,args.output,args.workers,args.batch_size,args.max_batches,args.scratch)

if __name__=='__main__': main()
