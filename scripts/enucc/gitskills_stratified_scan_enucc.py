"""Resumable stratified GitSkills CodeQL analysis; one database per context.
Python 3.10+. Does not import or execute extracted Python files.
"""
import argparse
import csv
import hashlib
import json
import re
import subprocess
import time
import os
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit, urljoin
from urllib.request import url2pathname

PACK = 'codeql/python-queries@1.9.2'
VERSION = '2.27.6'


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


EXPECTED = {'A': 100, 'B': 100, 'C': 100, 'D': 75}
EXPECTED_GROUPS = 310
EXPECTED_FILES = 3276
MANIFESTS = ['group_summary.csv', 'context_file_manifest.csv', 'selected_file_mapping.csv', 'experiment.json']
FIND_FIELDS = ['group','repository','artifact_path','rule_id','uri','start_line','message','entry_name','entry_sha','target_rank','reuse_group','scope','sarif_result_index','sarif_run_index','attempt']
GROUP_FIELDS = ['group','repository','artifact_path','file_records','representative_records','other_target_records','create_seconds','analyze_seconds','status','alerts','representative_alerts','additional_target_alerts','supporting_alerts','unmapped_alerts','error','attempt']
TARGET_FIELDS = ['rank','reuse_group','repositories','entry_sha','source_group','source_repository','source_artifact','source_filename','representative_alerts','additional_target_alerts','context_occurrences','completed_context_occurrences','representative_group_status','status']
STRATA_FIELDS = ['reuse_group','selected_hashes','representatives_with_alerts','representatives_without_mapped_alerts','incomplete_or_unmapped','representative_alert_occurrences']


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def atomic_json(path, obj):
    tmp = path.with_suffix(path.suffix + '.tmp')
    save_json(tmp, obj)
    os.replace(tmp, path)


def atomic_csv(path, rows, fields):
    tmp = path.with_suffix(path.suffix + '.tmp')
    write_csv(tmp, rows, fields)
    os.replace(tmp, path)


def stratum(n):
    return 'A' if n == 1 else 'B' if 2 <= n <= 10 else 'C' if 11 <= n <= 100 else 'D' if n > 100 else None


def load_context(context, sample_override=None):
    groups = read_csv(context / 'group_summary.csv')
    files = read_csv(context / 'context_file_manifest.csv')
    selected = read_csv(context / 'selected_file_mapping.csv')
    meta = json.loads((context / 'experiment.json').read_text(encoding='utf-8-sig'))
    n_targets = sum(EXPECTED.values())
    require((len(groups), len(files), len(selected)) == (EXPECTED_GROUPS, EXPECTED_FILES, n_targets), 'Unexpected context counts')
    require(Counter(r['reuse_group'] for r in selected) == EXPECTED, 'Unexpected stratum counts')
    targets = {r['entry_sha']: r for r in selected}
    require(len(targets) == n_targets and {int(r['rank']) for r in selected} == set(range(1, n_targets+1)), 'Duplicate or missing target hash/rank')
    sample = sample_override.resolve(strict=True) if sample_override is not None else Path(meta['sample'])
    require(digest(sample) == meta['sample_sha256'], 'Original sample checksum mismatch')
    sampled = read_csv(sample)
    keys = ('entry_sha','reuse_group','repositories')
    require(len(sampled) == n_targets and {tuple(r[k] for k in keys) for r in sampled} == {tuple(r[k] for k in keys) for r in selected}, 'Selected mapping differs from original sample')
    for s in selected:
        require(s['reuse_group'] == stratum(int(s['repositories'])), 'Invalid stratum assignment')
    groups_by_id = {r['group']: r for r in groups}
    require(len(groups_by_id) == len(groups) and len({(r['repository'],r['artifact_path']) for r in groups}) == len(groups), 'Duplicate group or skill location')
    by_group = defaultdict(list)
    file_keys = set()
    exact = set()
    for f in files:
        gid, name, sha = f['group'], f['entry_name'], f['entry_sha']
        require(gid in groups_by_id, 'Unknown group: ' + gid)
        gr = groups_by_id[gid]
        require((f['repository'],f['artifact_path']) == (gr['repository'],gr['artifact_path']), 'Context mismatch')
        require(f['status'] == 'verified_written' and sha == f['computed_git_sha'] and int(f['entry_size']) == int(f['exported_bytes']), f'Unverified record: {gid}/{name}')
        require(re.fullmatch('[0-9a-f]{40}',sha) is not None, 'Invalid hash')
        require(f['selected_hash_rank'] == (targets[sha]['rank'] if sha in targets else ''), 'Target rank mismatch')
        key = (gid,name.casefold())
        require(key not in file_keys, 'Duplicate or colliding source path')
        file_keys.add(key)
        exact.add((gid,name,sha,f['repository'],f['artifact_path']))
        by_group[gid].append(f)
    for s in selected:
        require(s['status'] == 'verified_in_context' and (s['group'],s['entry_name'],s['entry_sha'],s['repository'],s['artifact_path']) in exact, 'Missing verified representative')
    selected_counts = Counter(s['group'] for s in selected)
    for g in groups:
        gid = g['group']; n = len(by_group[gid]); ns = selected_counts[gid]
        require(re.fullmatch(r'group_\d{3}',gid) is not None, 'Invalid group identifier')
        require(g['status'] == 'ready' and int(g['skipped_files']) == 0 and n > 0 and n == int(g['eligible_files']) == int(g['verified_files']) and ns == int(g['selected_files']) == int(g['selected_verified']), 'Group count mismatch: ' + gid)
    return sorted(groups,key=lambda r:r['group']), by_group, selected, targets


def classify(f, targets):
    if f is None:
        return 'unmapped', None
    s = targets.get(f['entry_sha'])
    if s is None:
        return 'supporting', None
    if (f['group'],f['entry_name']) == (s['group'],s['entry_name']):
        return 'representative', s
    return 'additional_target', s


def base_row(g, files, targets):
    counts = Counter(classify(f, targets)[0] for f in files)
    return dict(group=g['group'],repository=g['repository'],artifact_path=g['artifact_path'],file_records=len(files),representative_records=counts['representative'],other_target_records=counts['additional_target'],status='pending')


def scan_group(g, files, targets, context, out, cli, threads):
    gid = g['group']; parent = out / gid
    parent.mkdir(exist_ok=True)
    # Every attempt is preserved, including interrupted or failed attempts.
    nums = [int(p.name.split('_')[1]) for p in parent.glob('attempt_*') if re.fullmatch(r'attempt_\d+',p.name)]
    folder = parent / f'attempt_{max(nums,default=0)+1:03d}'
    source = folder / 'source'; source.mkdir(parents=True)
    row = base_row(g,files,targets); row.update(status='failed',attempt=folder.name)
    findings = []
    by_name = {f['entry_name'].casefold():f for f in files}
    try:
        for f in files:
            name = f['entry_name']
            data = safe_path(context / gid / 'source',name).read_bytes()
            require(len(data) == int(f['entry_size']) and blob_sha(data) == f['entry_sha'], f'Source integrity failure: {name}')
            dest = safe_path(source,name); dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open('xb') as stream:
                stream.write(data)
        db, report = folder / 'db', folder / 'results.sarif'
        rc,row['create_seconds'] = run_command([cli,'database','create',str(db),'--language=python',f'--source-root={source}','--build-mode=none',f'--threads={threads}'],folder/'create.log',folder)
        require(rc == 0, f'CodeQL database create exit {rc}')
        rc,row['analyze_seconds'] = run_command([cli,'database','analyze',str(db),PACK,'--format=sarif-latest',f'--output={report}',f'--threads={threads}'],folder/'analyze.log',folder)
        require(rc == 0, f'CodeQL database analyze exit {rc}')
        runs = json.loads(report.read_text(encoding='utf-8-sig'))['runs']
        require(bool(runs), 'SARIF contains no runs')
        require(not any(i.get('executionSuccessful') is False for r in runs for i in r.get('invocations',[])), 'SARIF reports unsuccessful invocation')
        for run_index,run in enumerate(runs):
            for result_index,r in enumerate(run.get('results',[])):
                loc = (r.get('locations') or [{}])[0].get('physicalLocation',{})
                al = loc.get('artifactLocation',{})
                uri,_ = location_uri(al,run)
                f = map_location(al,run,source,by_name)
                scope,s = classify(f,targets)
                findings.append(dict(group=gid,repository=g['repository'],artifact_path=g['artifact_path'],rule_id=r.get('ruleId'),uri=uri,start_line=loc.get('region',{}).get('startLine'),message=r.get('message',{}).get('text'),entry_name=f['entry_name'] if f else '',entry_sha=f['entry_sha'] if f else '',target_rank=s['rank'] if s else '',reuse_group=s['reuse_group'] if s else '',scope=scope,sarif_result_index=result_index,sarif_run_index=run_index,attempt=folder.name))
        counts = Counter(f['scope'] for f in findings)
        row.update(status='completed_with_unmapped_alerts' if counts['unmapped'] else 'completed',alerts=len(findings),representative_alerts=counts['representative'],additional_target_alerts=counts['additional_target'],supporting_alerts=counts['supporting'],unmapped_alerts=counts['unmapped'])
    except Exception as exc:
        row['error'] = str(exc)
        findings = []
    checkpoint = dict(summary=row,findings=findings)
    atomic_json(folder/'checkpoint.json',checkpoint)
    # Latest checkpoint per group; the original attempt is also retained.
    atomic_json(parent/'checkpoint.json',checkpoint)
    return checkpoint


def collect(out,groups,by_group,selected,targets,checkpoints):
    summary = [checkpoints[g['group']]['summary'] if g['group'] in checkpoints else base_row(g,by_group[g['group']],targets) for g in groups]
    findings = [f for g in groups for f in checkpoints.get(g['group'],{}).get('findings',[])]
    statuses = {r['group']:r['status'] for r in summary}
    occurrences = defaultdict(list); alert_counts = defaultdict(Counter)
    for files in by_group.values():
        for f in files:
            if f['entry_sha'] in targets:
                occurrences[f['entry_sha']].append(f)
    for f in findings:
        if f['scope'] in ('representative','additional_target'):
            alert_counts[f['entry_sha']][f['scope']] += 1
    target_rows = []
    for s in sorted(selected,key=lambda r:int(r['rank'])):
        sha = s['entry_sha']; gid = s['group']; gs = statuses[gid]; counts = alert_counts[sha]
        n = counts['representative']
        status = 'mapped_alerts_reported' if n else 'no_mapped_alerts_reported' if gs == 'completed' else 'incomplete_or_unmapped'
        target_rows.append(dict(rank=s['rank'],reuse_group=s['reuse_group'],repositories=s['repositories'],entry_sha=sha,source_group=gid,source_repository=s['repository'],source_artifact=s['artifact_path'],source_filename=s['entry_name'],representative_alerts=n,additional_target_alerts=counts['additional_target'],context_occurrences=len(occurrences[sha]),completed_context_occurrences=sum(statuses[f['group']].startswith('completed') for f in occurrences[sha]),representative_group_status=gs,status=status))
    strata = []
    for group in EXPECTED:
        subset = [r for r in target_rows if r['reuse_group'] == group]; c = Counter(r['status'] for r in subset)
        strata.append(dict(reuse_group=group,selected_hashes=len(subset),representatives_with_alerts=c['mapped_alerts_reported'],representatives_without_mapped_alerts=c['no_mapped_alerts_reported'],incomplete_or_unmapped=c['incomplete_or_unmapped'],representative_alert_occurrences=sum(r['representative_alerts'] for r in subset)))
    atomic_csv(out/'group_summary.csv',summary,GROUP_FIELDS)
    atomic_csv(out/'findings.csv',findings,FIND_FIELDS)
    atomic_csv(out/'target_summary.csv',target_rows,TARGET_FIELDS)
    atomic_csv(out/'stratum_summary.csv',strata,STRATA_FIELDS)
    return summary,findings,strata


def version_ok(version):
    # Accept the CLI's trailing punctuation, but not another numeric version component.
    return re.search(r'(?<![\d.])2\.27\.6(?!\d|\.\d)',version) is not None


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--context',type=Path,required=True)
    p.add_argument('--sample',type=Path,required=True,help='Original sampling CSV; checksum verified against context experiment metadata')
    p.add_argument('--codeql',type=Path,required=True)
    p.add_argument('--workers',type=int,default=2)
    p.add_argument('--threads',type=int,default=2)
    p.add_argument('--max-groups',type=int,help='Maximum groups attempted in this invocation (for a staged benchmark)')
    p.add_argument('--resume',action='store_true',help='Resume the same scan; skip completed groups and retry failed ones')
    a = p.parse_args()
    if min(a.workers,a.threads) < 1 or (a.max_groups is not None and a.max_groups < 1):
        p.error('workers, threads and max-groups must be positive')
    context = a.context.resolve(strict=True); cli = str(a.codeql.resolve(strict=True))
    groups,by_group,selected,targets = load_context(context,a.sample)
    version = subprocess.check_output([cli,'version'],text=True)
    require(version_ok(version), 'Expected CodeQL 2.27.6; detected: ' + version)
    out = context.parent / context.name.replace('stratified_context_','stratified_scan_',1)
    require(out != context,'Context directory must begin with stratified_context_')
    config = dict(context=str(context),codeql=cli,codeql_version=version,query_pack=PACK,threads=a.threads,language='python',build_mode='none',manifest_sha256={n:digest(context/n) for n in MANIFESTS},sample_path=str(a.sample.resolve(strict=True)),sample_sha256=digest(a.sample.resolve(strict=True)),scanner_sha256=digest(Path(__file__)),target_hashes=len(targets),groups=len(groups),file_records=sum(map(len,by_group.values())),primary_unit='one designated representative per selected hash',note='No mapped alert is not a guarantee of security or full extractor coverage.')
    if a.resume:
        require(out.is_dir() and (out/'experiment.json').is_file(),'No existing scan to resume')
        require(json.loads((out/'experiment.json').read_text(encoding='utf-8-sig')) == config,'Experiment configuration changed; do not mix runs')
    else:
        out.mkdir()  # Refuse to overwrite existing scan.
        atomic_json(out/'experiment.json',config)
    lock = out/'scan.lock'
    try:
        with lock.open('x',encoding='utf-8') as f:
            f.write(str(os.getpid()))
    except FileExistsError:
        raise SystemExit('Scan lock exists. Do not run two instances; if the prior process crashed, verify it and all child CodeQL processes have stopped before removing scan.lock.')
    try:
        checkpoints = {}
        for g in groups:
            gid = g['group']; path = out/gid/'checkpoint.json'
            if path.is_file():
                cp = json.loads(path.read_text(encoding='utf-8-sig'))
                require(cp['summary']['group'] == gid, 'Checkpoint group mismatch')
                checkpoints[gid] = cp
        pending = [g for g in groups if not checkpoints.get(g['group'],{}).get('summary',{}).get('status','').startswith('completed')]
        if a.max_groups is not None:
            pending = pending[:a.max_groups]
        print('Output:',out,flush=True)
        print(f'Groups already completed: {sum(cp["summary"]["status"].startswith("completed") for cp in checkpoints.values())}/{len(groups)} | scheduled: {len(pending)} | workers: {a.workers} | threads per worker: {a.threads}',flush=True)
        start = time.perf_counter()
        collect(out,groups,by_group,selected,targets,checkpoints)
        queue = iter(pending)
        # Bounded submissions: Ctrl+C stops scheduling new work; active workers settle.
        with ThreadPoolExecutor(max_workers=a.workers) as pool:
            active = {}
            def submit_next():
                g = next(queue,None)
                if g is not None:
                    gid = g['group']
                    active[pool.submit(scan_group,g,by_group[gid],targets,context,out,cli,a.threads)] = gid
            for _ in range(min(a.workers,len(pending))):
                submit_next()
            try:
                while active:
                    done,_ = wait(active,return_when=FIRST_COMPLETED)
                    for future in done:
                        gid = active.pop(future)
                        cp = future.result(); checkpoints[gid] = cp
                        row = cp['summary']
                        print(f'{gid} | {row["status"]} | alerts: {row.get("alerts","not measured")} | {row.get("error", "")}',flush=True)
                        collect(out,groups,by_group,selected,targets,checkpoints)
                        submit_next()
            except KeyboardInterrupt:
                print('Interrupted: no new groups will be scheduled. Active workers may finish; checkpoints are retained.',flush=True)
                # Executor waits for active workers; their own checkpoints are atomic.
        # Re-read checkpoints, including any completed during interruption.
        for g in groups:
            path = out/g['group']/'checkpoint.json'
            if path.exists():
                checkpoints[g['group']] = json.loads(path.read_text(encoding='utf-8-sig'))
        summary,findings,strata = collect(out,groups,by_group,selected,targets,checkpoints)
        done = sum(r['status'].startswith('completed') for r in summary)
        failed = sum(r['status']=='failed' for r in summary)
        print(f'\nCompleted groups: {done}/{len(groups)} | Failed groups: {failed} | Pending: {len(groups)-done-failed}')
        print('Alert occurrences:',len(findings))
        print('Invocation elapsed seconds:',round(time.perf_counter()-start,2))
        for s in strata:
            print('Stratum',s['reuse_group'],'| flagged:',s['representatives_with_alerts'],'| no mapped alerts:',s['representatives_without_mapped_alerts'],'| incomplete:',s['incomplete_or_unmapped'])
        print('Output:',out)
    finally:
        lock.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
