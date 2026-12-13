"""Compare the fixed 30-pair GitSkills pilot using contextual CodeQL scans.
Read-only SQLite; source is staged as data, never imported or run by this script.
"""
import argparse, csv, hashlib, json, re, subprocess, time, sqlite3, sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit, urljoin
from urllib.request import url2pathname

PACK = 'codeql/python-queries@1.9.2'
PILOT_SHA256 = '5ed180a07873f28f7796d8ae4fe2a2aba1fcdcaf9d344612b9a9f9a13d65e1f1'
FILTER = """entry_type='file' AND lower(entry_name) LIKE '%.py'
AND content IS NOT NULL AND length(content)>0 AND instr(content,char(0))=0
AND substr(entry_name,1,2) <> '._' AND instr(entry_name,'/._')=0
AND substr(entry_name,1,9) <> '__MACOSX/' AND instr(entry_name,'/__MACOSX/')=0"""

def read_csv(path):
    with path.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))


def write_csv(path, rows, fields):
    with path.open('w', encoding='utf-8-sig', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def save_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=True), encoding='utf-8')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def safe_path(root, name):
    parts = name.split('/')
    require(not any(not p or p in ('.', '..') or re.search(r'[\\<>:"|?*\x00-\x1f]', p) or p.endswith((' ', '.')) or re.match(r'^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)', p, re.I) for p in parts), f'Unsafe path: {name}')
    target = root.joinpath(*parts)
    require(target.resolve().is_relative_to(root.resolve()), f'Path escapes root: {name}')
    return target


def blob_sha(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest()


def run_command(cmd, log, cwd):
    start = time.perf_counter()
    with log.open('w', encoding='utf-8') as f:
        f.write(json.dumps(cmd) + '\n'); f.flush()
        rc = subprocess.run(cmd, cwd=cwd, stdout=f, stderr=subprocess.STDOUT, check=False).returncode
    return rc, round(time.perf_counter() - start, 3)


def location_uri(loc, run):
    # SARIF may refer to an artifact by index instead of spelling out its URI.
    if 'index' in loc:
        artifacts = run.get('artifacts', [])
        i = loc['index']
        if not isinstance(i, int) or not 0 <= i < len(artifacts):
            return None, None
        loc = {**artifacts[i].get('location', {}), **loc}
    return loc.get('uri'), loc.get('uriBaseId')


def map_location(loc, run, source, by_name):
    """Resolve source-relative or file URI locations; never guess by basename."""
    uri, base = location_uri(loc, run)
    if not isinstance(uri, str) or not uri:
        return None
    bases = run.get('originalUriBaseIds', {})
    def resolve_base(b, seen):
        if b in seen:
            return None
        if b not in bases:
            return source.as_uri() + '/' if b == '%SRCROOT%' else None
        item = bases[b]
        val = item.get('uri', '')
        parent = item.get('uriBaseId')
        if parent:
            prefix = resolve_base(parent, seen | {b})
            return urljoin(prefix, val) if prefix else None
        if not val and b == '%SRCROOT%':
            return source.as_uri() + '/'
        if not urlsplit(val).scheme:
            return urljoin(source.as_uri() + '/', val)
        return val
    try:
        if base:
            prefix = resolve_base(base, set())
            if prefix is None:
                return None
            uri = urljoin(prefix, uri)
        parts = urlsplit(uri)
        if parts.query or parts.fragment:
            return None
        if parts.scheme == 'file' and parts.netloc in ('', 'localhost'):
            path = Path(url2pathname(parts.path))
        elif not parts.scheme and not parts.netloc:
            path = Path(unquote(parts.path).replace('\\', '/'))
            if not path.is_absolute():
                path = source / path
        else:
            return None
        relative = path.resolve().relative_to(source.resolve()).as_posix()
        return by_name.get(relative.casefold())
    except (ValueError, OSError, RuntimeError):
        return None


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def side_key(row, side):
    return (row[side+'_repository'], row[side+'_artifact'], row['filename'], row[side+'_sha'])


def extract(con, folder, key):
    repo, artifact, filename, sha = key
    source = folder / 'source'
    source.mkdir()
    records = list(con.execute(f"""SELECT entry_name,entry_sha,entry_size,content
        FROM artifact_siblings WHERE repo_full_name=? AND artifact_path=? AND {FILTER}
        ORDER BY entry_name,entry_sha""", (repo,artifact)))
    counts = Counter(r[0].casefold() for r in records)
    manifest = []
    by_name = {}
    for name, recorded, size, content in records:
        item = dict(entry_name=name,entry_sha=recorded,entry_size=size,computed_git_sha='',exported_bytes='',status='rejected',error='')
        try:
            dest = safe_path(source,name)
            require(counts[name.casefold()]==1,'Ambiguous case-insensitive path')
            data = content.encode('utf-8') if isinstance(content,str) else content
            require(isinstance(data,bytes),'Unexpected source type')
            item.update(computed_git_sha=blob_sha(data),exported_bytes=len(data))
            require(item['computed_git_sha']==recorded and len(data)==size,'Git blob SHA-1 or byte-size mismatch')
            dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open('xb') as f: f.write(data)
            item['status']='verified'
            by_name[name.casefold()] = item
        except (ValueError,OSError,UnicodeError) as exc:
            item['error']=str(exc)
        manifest.append(item)
    write_csv(folder/'source_manifest.csv',manifest,['entry_name','entry_sha','entry_size','computed_git_sha','exported_bytes','status','error'])
    target=by_name.get(filename.casefold())
    ready=bool(records) and len(by_name)==len(records) and target is not None and target['entry_name']==filename and target['entry_sha']==sha
    return source,by_name,len(records),ready


FIELDS=['context','repository','artifact_path','filename','entry_sha','eligible_files','verified_files','coverage_scanned','coverage_total','status','target_alerts','supporting_alerts','unmapped_alerts','create_seconds','analyze_seconds','error']
FIND=['context','scope','rule_id','entry_name','entry_sha','uri','start_line','message','sarif_run_index','sarif_result_index']
PAIR=['case','similarity','structural_similarity','reference_context','candidate_context','reference_status','candidate_status','reference_target_alerts','candidate_target_alerts','reference_rule_counts','candidate_rule_counts','reference_only_rules','candidate_only_rules','comparison_status']


def scan(con, folder, cid, key, cli, threads):
    repo,artifact,filename,sha=key
    row=dict(context=cid,repository=repo,artifact_path=artifact,filename=filename,entry_sha=sha,status='failed',error='')
    findings=[]
    folder.mkdir()
    try:
        source,files,n,ready=extract(con,folder,key)
        row.update(eligible_files=n,verified_files=len(files))
        if not ready:
            row.update(status='excluded_incomplete_source_context',error='One or more source records or the designated target could not be verified')
            return row,findings
        db=folder/'db'; report=folder/'results.sarif'
        rc,row['create_seconds']=run_command([cli,'database','create',str(db),'--language=python',f'--source-root={source}','--build-mode=none',f'--threads={threads}'],folder/'create.log',folder)
        require(rc==0,f'CodeQL create exit {rc}')
        rc,row['analyze_seconds']=run_command([cli,'database','analyze',str(db),PACK,'--format=sarif-latest',f'--output={report}',f'--threads={threads}'],folder/'analyze.log',folder)
        require(rc==0,f'CodeQL analyze exit {rc}')
        coverage=re.findall(r'CodeQL scanned (\d+) out of (\d+) Python files',(folder/'analyze.log').read_text(encoding='utf-8',errors='replace'))
        full=False
        if len(coverage)==1:
            a,b=map(int,coverage[0]); row.update(coverage_scanned=a,coverage_total=b); full=(a==b==n)
        runs=json.loads(report.read_text(encoding='utf-8-sig'))['runs']
        require(bool(runs),'SARIF contains no runs')
        require(not any(i.get('executionSuccessful') is False for r in runs for i in r.get('invocations',[])),'SARIF unsuccessful invocation')
        for ri,run in enumerate(runs):
            for i,result in enumerate(run.get('results',[])):
                loc=(result.get('locations') or [{}])[0].get('physicalLocation',{})
                al=loc.get('artifactLocation',{})
                f=map_location(al,run,source,files)
                rule=result.get('ruleId')
                scope='unmapped' if not f or not rule else 'target' if f['entry_name']==filename and f['entry_sha']==sha else 'supporting'
                findings.append(dict(context=cid,scope=scope,rule_id=rule,entry_name=f['entry_name'] if f else '',entry_sha=f['entry_sha'] if f else '',uri=location_uri(al,run)[0],start_line=loc.get('region',{}).get('startLine'),message=result.get('message',{}).get('text'),sarif_run_index=ri,sarif_result_index=i))
        c=Counter(f['scope'] for f in findings)
        row.update(target_alerts=c['target'],supporting_alerts=c['supporting'],unmapped_alerts=c['unmapped'],status='completed' if full and not c['unmapped'] else 'incomplete_coverage_or_unmapped')
    except Exception as exc:
        row['error']=str(exc)
        findings=[]
    return row,findings


def compare(p, keys, summaries, findings):
    a,b=(keys[side_key(p,s)] for s in ('reference','candidate'))
    x,y=(summaries.get(c,{'status':'pending'}) for c in (a,b))
    row=dict(case=p['case'],similarity=p['similarity'],structural_similarity=p['structural_similarity'],reference_context=a,candidate_context=b,reference_status=x['status'],candidate_status=y['status'],reference_target_alerts=x.get('target_alerts',''),candidate_target_alerts=y.get('target_alerts',''),comparison_status='incomplete')
    if x['status']==y['status']=='completed':
        ca,cb=(Counter(f['rule_id'] for f in findings if f['context']==c and f['scope']=='target') for c in (a,b))
        row.update(reference_rule_counts=json.dumps(dict(ca),sort_keys=True),candidate_rule_counts=json.dumps(dict(cb),sort_keys=True),reference_only_rules=json.dumps(sorted(ca.keys()-cb.keys())),candidate_only_rules=json.dumps(sorted(cb.keys()-ca.keys())),comparison_status='different_rule_presence' if ca.keys()!=cb.keys() else 'same_rule_presence_different_counts' if ca!=cb else 'same_rule_counts')
    return row


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--database',type=Path,required=True)
    p.add_argument('--pilot',type=Path,required=True)
    p.add_argument('--dual',type=Path,required=True)
    p.add_argument('--codeql',type=Path,required=True)
    p.add_argument('--threads',type=int,default=2)
    a=p.parse_args(); require(a.threads>0,'threads must be positive')
    db=a.database.resolve(strict=True); pilot=a.pilot.resolve(strict=True); dual=a.dual.resolve(strict=True); cli=str(a.codeql.resolve(strict=True))
    require(digest(pilot)==PILOT_SHA256,'Pilot CSV does not match the original uploaded sample')
    pairs=read_csv(pilot); drows=read_csv(dual); d={r['case']:r for r in drows}
    require(len(pairs)==len(drows)==len(d)==30 and set(d)=={r['case'] for r in pairs},'Expected the same 30 pilot cases')
    for r in pairs:
        dr=d[r['case']]
        require(all(dr[k]==v for k,v in r.items()),'Dual similarity row differs from original pilot: '+r['case'])
        require(0<=float(dr['structural_similarity'])<=1,'Invalid structural score')
        r['structural_similarity']=dr['structural_similarity']
        require(r['reference_repository']!=r['candidate_repository'] and r['reference_sha']!=r['candidate_sha'],'Not a cross-repository distinct-hash pair')
    version=subprocess.check_output([cli,'version'],text=True)
    require(re.search(r'(?<![\d.])2\.27\.6(?!\d|\.\d)',version) is not None,'Expected CodeQL 2.27.6')
    keys={}
    for r in pairs:
        for s in ('reference','candidate'):
            k=side_key(r,s)
            if k not in keys: keys[k]=f'context_{len(keys)+1:03d}'
    require(len(keys)==31,'Unexpected number of distinct designated contexts')
    out=dual.parent/('pair_security_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')); out.mkdir()
    save_json(out/'experiment.json',dict(database=str(db),database_size=db.stat().st_size,database_mtime_ns=db.stat().st_mtime_ns,pilot=str(pilot),pilot_sha256=digest(pilot),dual=str(dual),dual_sha256=digest(dual),script_sha256=digest(Path(__file__)),python=sys.version,codeql_version=version,query_pack=PACK,threads=a.threads,filter=FILTER,build_mode='none',pairs=len(pairs),contexts=len(keys),note='Selected contextual comparison; same rule presence/count does not prove same vulnerabilities. No temporal or causal inference.'))
    summaries={}; findings=[]
    print('Output:',out,flush=True)
    with sqlite3.connect(db.as_uri()+'?mode=ro',uri=True) as con:
        con.execute('PRAGMA query_only=ON'); con.execute('BEGIN')
        for key,cid in keys.items():
            row,fs=scan(con,out/cid,cid,key,cli,a.threads)
            summaries[cid]=row; findings.extend(fs)
            save_json(out/cid/'checkpoint.json',dict(summary=row,findings=fs))
            write_csv(out/'context_summary.csv',list(summaries.values()),FIELDS)
            write_csv(out/'findings.csv',findings,FIND)
            comparisons=[compare(r,keys,summaries,findings) for r in pairs]
            write_csv(out/'pair_comparison.csv',comparisons,PAIR)
            print(cid,row['status'],'target alerts:',row.get('target_alerts','not measured'),row['error'],flush=True)
    print('Context statuses:',dict(Counter(r['status'] for r in summaries.values())))
    print('Pair comparison statuses:',dict(Counter(r['comparison_status'] for r in comparisons)))
    print('Output:',out)

if __name__=='__main__':
    main()
