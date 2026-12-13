"""Scan verified GitSkills contexts with the original pilot's CodeQL configuration.
Python 3.10+. Does not import or execute extracted Python files.
"""
import argparse
import csv
import hashlib
import json
import re
import subprocess
import time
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


def load_context(context):
    groups = read_csv(context / 'group_summary.csv')
    files = read_csv(context / 'context_file_manifest.csv')
    selected = read_csv(context / 'selected_file_mapping.csv')
    require(len(groups) == 13 and len(files) == 114 and len(selected) == 50, 'Unexpected experiment counts (expected 13 groups, 114 records, 50 targets)')
    ranks = {r['entry_sha']: int(r['rank']) for r in selected}
    require(len(ranks) == 50 and set(ranks.values()) == set(range(1, 51)), 'Target hashes or ranks are not unique')
    groups_by_id = {r['group']: r for r in groups}
    require(len(groups_by_id) == len(groups), 'Duplicate group identifier')
    by_group = defaultdict(list)
    file_keys = set()
    for f in files:
        gid = f['group']; name = f['entry_name']; sha = f['entry_sha']
        require(gid in groups_by_id, f'Unknown group: {gid}')
        gr = groups_by_id[gid]
        require((f['repository'], f['artifact_path']) == (gr['repository'], gr['artifact_path']), f'Context mismatch: {gid}/{name}')
        require(f['status'] == 'verified_written' and sha == f['computed_git_sha'] and f['entry_size'] == f['exported_bytes'], f'Unverified manifest record: {gid}/{name}')
        require(re.fullmatch('[0-9a-f]{40}', sha) is not None, f'Invalid hash: {gid}/{name}')
        require(f['selected_hash_rank'] == (str(ranks[sha]) if sha in ranks else ''), f'Target rank mismatch: {gid}/{name}')
        k = (gid, name.casefold())
        require(k not in file_keys, f'Duplicate or colliding path: {gid}/{name}')
        file_keys.add(k)
        by_group[gid].append(f)
    exact = {(f['group'], f['entry_name'], f['entry_sha'], f['repository'], f['artifact_path']) for f in files}
    for s in selected:
        require(s['status'] == 'verified_in_context' and (s['group'], s['entry_name'], s['entry_sha'], s['repository'], s['artifact_path']) in exact, f'Missing representative: rank {s["rank"]}')
    for g in groups:
        gid = g['group']
        require(re.fullmatch(r'group_\d{3}', gid) is not None, f'Invalid group identifier: {gid}')
        n = len(by_group[gid]); ns = sum(s['group'] == gid for s in selected)
        require(g['status'] == 'ready' and int(g['skipped_files']) == 0 and n == int(g['eligible_files']) == int(g['verified_files']) and ns == int(g['selected_files']) == int(g['selected_verified']), f'Group count mismatch: {gid}')
    return groups, by_group, selected, ranks


FIND_FIELDS = ['group','repository','artifact_path','rule_id','uri','start_line','message','entry_name','entry_sha','target_rank','scope']
GROUP_FIELDS = ['group','repository','artifact_path','file_records','target_file_records','create_seconds','analyze_seconds','status','alerts','target_alerts','supporting_alerts','unmapped_alerts','error']
TARGET_FIELDS = ['rank','entry_sha','source_group','source_repository','source_artifact','source_filename','context_occurrences','completed_context_occurrences','mapped_alerts','representative_alerts','status']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--context', type=Path, required=True)
    p.add_argument('--codeql', type=Path, default=Path(r'E:\Tools\codeql\codeql.exe'))
    p.add_argument('--threads', type=int, default=2)
    a = p.parse_args()
    if a.threads < 1:
        p.error('threads must be positive')
    context = a.context.resolve(strict=True)
    cli = str(a.codeql.resolve(strict=True))
    groups, by_group, selected, ranks = load_context(context)
    version = subprocess.check_output([cli, 'version'], text=True)
    require(re.search(r'(?<![\d.])2\.27\.6(?!\d|\.\d)', version) is not None, f'Expected CodeQL 2.27.6; detected version output: {version.strip()}')
    out = context.parent / ('reuse_scan_' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ'))
    out.mkdir()
    manifests = ['group_summary.csv','context_file_manifest.csv','selected_file_mapping.csv']
    save_json(out / 'experiment.json', dict(context=str(context), codeql_version=version, query_pack=PACK, threads=a.threads, language='python', build_mode='none', input_manifest_sha256={n:hashlib.sha256((context/n).read_bytes()).hexdigest() for n in manifests}, target_hashes=len(ranks), groups=len(groups), file_records=sum(map(len,by_group.values())), note='One database per context; target scope by full file hash, including additional occurrences. No-alert means no mapped reported alert, not proven secure or full extraction coverage.'))
    print('Run folder:', out, flush=True)
    findings = []; summary = []
    for g in sorted(groups, key=lambda r:r['group']):
        gid = g['group']; files = by_group[gid]
        folder = out / gid; source = folder / 'source'; source.mkdir(parents=True)
        by_name = {f['entry_name'].casefold():f for f in files}
        row = dict(group=gid, repository=g['repository'], artifact_path=g['artifact_path'], file_records=len(files), target_file_records=sum(f['entry_sha'] in ranks for f in files), status='failed')
        print(f'{gid} | {g["repository"]} | {len(files)} files', flush=True)
        try:
            # Stage only the manifest-listed files; never mutate the original extraction.
            for f in files:
                name = f['entry_name']
                data = safe_path(context / gid / 'source', name).read_bytes()
                require(len(data) == int(f['entry_size']) and blob_sha(data) == f['entry_sha'], f'Source integrity check failed: {name}')
                dest = safe_path(source, name); dest.parent.mkdir(parents=True, exist_ok=True); dest.write_bytes(data)
            db = folder / 'db'; report = folder / 'results.sarif'
            rc,row['create_seconds'] = run_command([cli,'database','create',str(db),'--language=python',f'--source-root={source}','--build-mode=none',f'--threads={a.threads}'],folder/'create.log',folder)
            require(rc == 0, f'CodeQL database create exit {rc}')
            rc,row['analyze_seconds'] = run_command([cli,'database','analyze',str(db),PACK,'--format=sarif-latest',f'--output={report}',f'--threads={a.threads}'],folder/'analyze.log',folder)
            require(rc == 0, f'CodeQL database analyze exit {rc}')
            runs = json.loads(report.read_text(encoding='utf-8-sig'))['runs']
            require(bool(runs), 'SARIF contains no runs')
            require(not any(i.get('executionSuccessful') is False for run in runs for i in run.get('invocations',[])), 'SARIF reports unsuccessful invocation')
            group_findings = []
            for run in runs:
                for r in run.get('results', []):
                    loc = (r.get('locations') or [{}])[0].get('physicalLocation', {})
                    al = loc.get('artifactLocation', {})
                    uri,_ = location_uri(al,run)
                    f = map_location(al,run,source,by_name)
                    sha = f['entry_sha'] if f else ''
                    rank = ranks.get(sha, '')
                    scope = 'target' if rank else ('supporting' if f else 'unmapped')
                    group_findings.append(dict(group=gid,repository=g['repository'],artifact_path=g['artifact_path'],rule_id=r.get('ruleId'),uri=uri,start_line=loc.get('region',{}).get('startLine'),message=r.get('message',{}).get('text'),entry_name=f['entry_name'] if f else '',entry_sha=sha,target_rank=rank,scope=scope))
            counts = Counter(f['scope'] for f in group_findings)
            row.update(status='completed_with_unmapped_alerts' if counts['unmapped'] else 'completed',alerts=len(group_findings),target_alerts=counts['target'],supporting_alerts=counts['supporting'],unmapped_alerts=counts['unmapped'])
            findings.extend(group_findings)
        except Exception as e:
            row['error'] = str(e)
        summary.append(row)
        write_csv(out/'group_summary.csv',summary,GROUP_FIELDS)
        write_csv(out/'findings.csv',findings,FIND_FIELDS)
        print(' ',row['status'],'alerts:',row.get('alerts','not measured'),row.get('error',''),flush=True)
    statuses = {r['group']:r['status'] for r in summary}
    target_rows = []
    for s in sorted(selected,key=lambda r:int(r['rank'])):
        sha = s['entry_sha']
        occurrences = [f for fs in by_group.values() for f in fs if f['entry_sha']==sha]
        completed = sum(statuses.get(f['group'],'').startswith('completed') for f in occurrences)
        alerts = [f for f in findings if f['entry_sha']==sha and f['scope']=='target']
        rep_alerts = sum(f['group']==s['group'] and f['entry_name']==s['entry_name'] for f in alerts)
        complete = completed == len(occurrences) and all(statuses[f['group']]=='completed' for f in occurrences)
        status = 'mapped_alerts_reported' if alerts else ('no_mapped_alerts_reported' if complete else 'incomplete_or_unmapped')
        target_rows.append(dict(rank=s['rank'],entry_sha=sha,source_group=s['group'],source_repository=s['repository'],source_artifact=s['artifact_path'],source_filename=s['entry_name'],context_occurrences=len(occurrences),completed_context_occurrences=completed,mapped_alerts=len(alerts),representative_alerts=rep_alerts,status=status))
    write_csv(out/'target_summary.csv',target_rows,TARGET_FIELDS)
    counts = Counter(f['scope'] for f in findings)
    print('\nCompleted groups:',sum(s.startswith('completed') for s in statuses.values()),'/',len(groups))
    print('Alert occurrences:',len(findings),'| target:',counts['target'],'| supporting:',counts['supporting'],'| unmapped:',counts['unmapped'])
    print('Distinct target hashes with mapped alerts:',sum(r['mapped_alerts']>0 for r in target_rows),'/',len(target_rows))
    print('Output:',out)


if __name__ == '__main__':
    main()
