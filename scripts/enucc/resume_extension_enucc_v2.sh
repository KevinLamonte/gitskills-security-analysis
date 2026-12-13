#!/bin/bash
#SBATCH --job-name=gitskills_full
#SBATCH --partition=short
#SBATCH --cpus-per-task=8
#SBATCH --mem=32G
#SBATCH --time=04:00:00
#SBATCH --output=logs/extension_full_%j.log
set -euo pipefail
module load apps/anaconda3/2024.10/bin
cd "$HOME/gitskills"
python -u - <<'PY'
import csv, hashlib, json, re, shutil, subprocess
from pathlib import Path
root = Path('data/extension_scan_20261207T121823_974412Z').resolve(strict=True)

def check_quota():
    output = subprocess.check_output(['quota','-s'], text=True, stderr=subprocess.STDOUT)
    print(output, flush=True)
    lines = output.splitlines()
    matches = [i for i, line in enumerate(lines) if '/export/users' in line]
    if len(matches) != 1:
        raise SystemExit('Unrecognised quota output; stopping for review')
    i = matches[0]
    row = lines[i].split()
    if len(row) == 1 and i + 1 < len(lines):
        row += lines[i + 1].split()
    if len(row) != 7 or any('*' in x for x in row):
        raise SystemExit('Unexpected quota fields; stopping for review')
    val = row[4]
    m = re.fullmatch(r'(\d+(?:\.\d+)?)([kKmM]?)', val)
    if not m:
        raise SystemExit('Unrecognised file count; stopping for review')
    count = float(m[1]) * {'':1,'k':1024,'m':1024**2}[m[2].lower()]
    if count >= 100000:
        raise SystemExit('File quota safety threshold reached; stopping for review')

def cleanup():
    if (root/'scan.lock').exists():
        raise SystemExit('Scanner lock present; no cleanup permitted')
    removed = 0
    for cp in sorted(root.glob('group_*/checkpoint.json')):
        if not re.fullmatch(r'group_\d{4}', cp.parent.name):
            raise SystemExit('Unexpected group path')
        record = json.loads(cp.read_text(encoding='utf-8-sig'))
        row = record['summary']
        if row['status'] != 'completed' or row.get('coverage_status') != 'full':
            continue
        if row['group'] != cp.parent.name or not re.fullmatch(r'attempt_\d+',row['attempt']):
            raise SystemExit('Checkpoint identity mismatch')
        attempt = cp.parent / row['attempt']
        db = attempt/'db'
        if not db.exists():
            continue
        if db.is_symlink() or attempt.is_symlink() or cp.parent.is_symlink():
            raise SystemExit('Unexpected symlink; stopping')
        files = [attempt/n for n in ('checkpoint.json','results.sarif','create.log','analyze.log')]
        if not all(p.is_file() and p.stat().st_size for p in files):
            raise SystemExit(f'Missing evidence in {attempt}')
        if json.loads(files[0].read_text(encoding='utf-8-sig')) != record:
            raise SystemExit(f'Checkpoint mismatch in {attempt}')
        runs = json.loads(files[1].read_text(encoding='utf-8-sig'))['runs']
        if not runs or sum(len(r.get('results',[])) for r in runs) != int(row['alerts']):
            raise SystemExit(f'SARIF count mismatch in {attempt}')
        evidence = {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
        # Record intention before removing only the regenerable database.
        audit = dict(group=row['group'],attempt=row['attempt'],evidence_sha256=evidence)
        with (root/'database_cleanup.jsonl').open('a',encoding='utf-8') as f:
            f.write(json.dumps(dict(audit,action='planned'))+'\n')
        shutil.rmtree(db)
        with (root/'database_cleanup.jsonl').open('a',encoding='utf-8') as f:
            f.write(json.dumps(dict(audit,action='removed'))+'\n')
        removed += 1
    print(f'Intermediate databases removed: {removed}',flush=True)

def counts():
    with (root/'group_summary.csv').open(encoding='utf-8-sig',newline='') as f:
        rows=list(csv.DictReader(f))
    if len(rows)!=1011:
        raise SystemExit('Unexpected context count')
    return (sum(r['status'].startswith('completed') for r in rows),sum(r['status']=='failed' for r in rows),sum(r['status']=='excluded_incomplete_source_context' for r in rows))

while True:
    cleanup()
    done,failed,excluded = counts()
    print(f'Batch progress: completed={done}, failed={failed}, excluded={excluded}',flush=True)
    if failed or excluded != 7:
        raise SystemExit('Unexpected failed/excluded contexts; stopping for review')
    if done == 1004:
        print('FULL SCAN COMPLETE',flush=True)
        break
    check_quota()
    subprocess.run(['bash','scripts/run_extension_enucc.sh','--resume','--max-groups','20'],check=True)
    if counts()[0] <= done:
        raise SystemExit('No progress; stopping for review')
PY
