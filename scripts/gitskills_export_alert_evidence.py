"""Export read-only evidence for representative CodeQL alerts; never execute source."""
import argparse, csv, hashlib, io, json, re, zipfile
from pathlib import Path
from collections import defaultdict


def need(ok, message):
    if not ok:
        raise ValueError(message)


def rows(path):
    with path.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def blob(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode('ascii')+b'\0'+data).hexdigest()


def export(root, output):
    root = root.resolve(strict=True)
    output = output.resolve()
    need(not output.exists(), f'Refusing to overwrite {output}')
    need(not (root/'scan.lock').exists(), 'Scan lock present; export only after job completion')
    findings = rows(root/'findings.csv')
    reps = [r for r in findings if r['scope']=='representative']
    groups = {r['group']:r for r in rows(root/'group_summary.csv')}
    by_attempt = defaultdict(list)
    for r in reps:
        gid, attempt = r['group'], r['attempt']
        need(re.fullmatch(r'group_\d+', gid) and re.fullmatch(r'attempt_\d+', attempt), 'Invalid context or attempt')
        need(groups[gid]['attempt']==attempt and groups[gid]['status'].startswith('completed'), 'Finding not from completed designated attempt')
        by_attempt[gid,attempt].append(r)
    need(bool(reps), 'No representative alerts found')
    tmp = output.with_suffix(output.suffix+'.partial')
    need(not tmp.exists(), f'Remove or rename existing incomplete archive {tmp} after checking it')
    manifest = {}
    def add(z, path):
        need(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root), f'Missing/unsafe evidence file {path}')
        name = path.relative_to(root).as_posix()
        data = path.read_bytes()
        z.writestr(name,data)
        manifest[name] = digest(data)
    with zipfile.ZipFile(tmp,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name in ('findings.csv','group_summary.csv','target_summary.csv','stratum_summary.csv','experiment.json'):
            add(z, root/name)
        if (root/'database_cleanup.jsonl').is_file():
            add(z, root/'database_cleanup.jsonl')
        for (gid,attempt), alerts in sorted(by_attempt.items()):
            folder = root/gid/attempt
            source = folder/'source'
            need(source.is_dir() and not source.is_symlink(), f'Missing source {source}')
            sarif = json.loads((folder/'results.sarif').read_text(encoding='utf-8-sig'))
            for r in alerts:
                parts = r['entry_name'].split('/')
                need(all(x not in ('','.','..') and '\\' not in x for x in parts), 'Invalid source path')
                target = source.joinpath(*parts)
                need(target.resolve().is_relative_to(source.resolve()) and target.is_file(), 'Missing target')
                need(blob(target.read_bytes())==r['entry_sha'], f'Target hash mismatch: {gid}/{r["entry_name"]}')
                hit = sarif['runs'][int(r['sarif_run_index'])]['results'][int(r['sarif_result_index'])]
                need(hit.get('ruleId')==r['rule_id'], 'SARIF rule mismatch')
                loc = hit['locations'][0]['physicalLocation']['region']
                need(str(loc['startLine'])==r['start_line'], 'SARIF line mismatch')
            for name in ('results.sarif','create.log','analyze.log','checkpoint.json'):
                add(z,folder/name)
            for path in sorted(source.rglob('*')):
                need(not path.is_symlink(), f'Unexpected symlink: {path}')
                if path.is_file(): add(z,path)
            print(f'{gid}/{attempt}: {len(alerts)} representative alerts exported',flush=True)
        z.writestr('evidence_manifest.json',json.dumps({'representative_alerts':len(reps),'contexts':len(by_attempt),'files_sha256':manifest},indent=2))
    with zipfile.ZipFile(tmp) as z:
        need(z.testzip() is None, 'Archive integrity failure')
    tmp.rename(output)
    print(f'Exported {len(reps)} representative alerts from {len(by_attempt)} contexts: {output}')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--scan',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    export(a.scan,a.output)
