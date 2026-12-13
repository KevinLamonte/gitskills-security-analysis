#!/bin/bash
#SBATCH --job-name=gitskills_parallel
#SBATCH --partition=long
#SBATCH --cpus-per-task=16
#SBATCH --mem=64G
#SBATCH --time=01:00:00
#SBATCH --output=logs/parallel_%j.log
set -euo pipefail
module load apps/anaconda3/2024.10/bin
cd "$HOME/gitskills"
python -u - <<'PY'
import csv, hashlib, importlib.util, json, os, random, re, shutil, subprocess, time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

root = Path.cwd()
context = root/'data/extension_context_20261207T121823_974412Z'
previous = root/'data/extension_scan_20261207T121823_974412Z'
sample = root/'data/extension_sample.csv'
scanner = root/'scripts/gitskills_extension_scan_enucc_v2.py'
cli = str((root/'tools/codeql/codeql').resolve(strict=True))
spec = importlib.util.spec_from_file_location('existing_scanner', scanner)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
version = subprocess.check_output([cli,'version'], text=True)
m.require(m.version_ok(version), 'CodeQL version mismatch')
old_config = json.loads((previous/'experiment.json').read_text(encoding='utf-8-sig'))
m.require(old_config['scanner_sha256'] == m.digest(scanner), 'Scanner differs from original experiment')
m.require(old_config['query_pack'] == m.PACK and old_config['threads'] == 2, 'Original configuration differs')
for n, expected in old_config['manifest_sha256'].items():
    m.require(m.digest(context/n) == expected, 'Original manifest differs: '+n)
m.require(m.digest(sample) == old_config['sample_sha256'], 'Original sample differs')
groups, by_group, selected, targets = m.load_context(context, sample)
old_rows = {r['group']:r for r in m.read_csv(previous/'group_summary.csv')}
old_findings = m.read_csv(previous/'findings.csv')
eligible = [g for g in groups if g['status']=='ready' and old_rows[g['group']]['status']=='completed' and old_rows[g['group']]['coverage_status']=='full' and int(old_rows[g['group']]['unmapped_alerts'])==0]
chosen = sorted(random.Random(47).sample(eligible, 16), key=lambda g:g['group'])
out = root/'data'/('parallel_benchmark_'+os.environ['SLURM_JOB_ID'])
out.mkdir()

def signature(findings):
    return Counter((str(f.get('entry_sha') or ''),str(f.get('entry_name') or ''),str(f.get('rule_id') or ''),str(f.get('start_line') or '')) for f in findings)

def quota_check():
    raw = subprocess.check_output(['quota','-s'],text=True,stderr=subprocess.STDOUT)
    print(raw,flush=True)
    lines = raw.splitlines()
    matches = [i for i,l in enumerate(lines) if '/export/users' in l]
    m.require(len(matches)==1,'Cannot identify quota filesystem')
    i=matches[0]; fields=lines[i].split()
    if len(fields)==1 and i+1<len(lines): fields+=lines[i+1].split()
    m.require(len(fields)==7 and not any('*' in v for v in fields),'Unexpected quota format or exceeded quota')
    v=re.fullmatch(r'(\d+(?:\.\d+)?)([kKmM]?)', fields[4])
    m.require(v is not None,'Cannot parse quota file count')
    n=float(v[1])*{'':1,'k':1024,'m':1024**2}[v[2].lower()]
    m.require(n<100000,'File quota safety threshold reached')

meta=dict(seed=47,selected_groups=[g['group'] for g in chosen],workers=[4,8],threads_per_worker=2,codeql_version=version,query_pack=m.PACK,scanner_sha256=m.digest(scanner),original_experiment_sha256=m.digest(previous/'experiment.json'),source_manifest_sha256=m.digest(context/'context_file_manifest.csv'),original_findings_sha256=m.digest(previous/'findings.csv'),original_group_summary_sha256=m.digest(previous/'group_summary.csv'))
m.atomic_json(out/'experiment.json',meta)
results={}
for workers in (4,8):
    quota_check()
    dest=out/f'workers_{workers}'; dest.mkdir()
    started=time.perf_counter(); checkpoints={}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures={pool.submit(m.scan_group,g,by_group[g['group']],targets,context,dest,cli,2):g['group'] for g in chosen}
        for future in as_completed(futures):
            gid=futures[future]; cp=future.result(); checkpoints[gid]=cp
            r=cp['summary']; print(workers,gid,r['status'],r.get('coverage_status'),r.get('alerts'),flush=True)
            # Keep every log, SARIF and checkpoint. Remove only successful, regenerable databases.
            if r['status']=='completed' and r.get('coverage_status')=='full':
                attempt=dest/gid/r['attempt']; db=attempt/'db'
                evidence={name:m.digest(attempt/name) for name in ('create.log','analyze.log','results.sarif','checkpoint.json')}
                m.atomic_json(attempt/'database_cleanup_evidence.json',evidence)
                if db.is_dir() and not db.is_symlink(): shutil.rmtree(db)
    elapsed=time.perf_counter()-started
    summary=[checkpoints[g['group']]['summary'] for g in chosen]
    findings=[f for g in chosen for f in checkpoints[g['group']]['findings']]
    m.atomic_csv(dest/'group_summary.csv',summary,m.GROUP_FIELDS)
    m.atomic_csv(dest/'findings.csv',findings,m.FIND_FIELDS)
    matches={g['group']:signature(checkpoints[g['group']]['findings'])==signature([f for f in old_findings if f['group']==g['group']]) for g in chosen}
    complete=all(r['status']=='completed' and r.get('coverage_status')=='full' for r in summary)
    result=dict(workers=workers,elapsed_seconds=round(elapsed,3),completed_full_groups=sum(r['status']=='completed' and r.get('coverage_status')=='full' for r in summary),alerts=len(findings),matches_original=matches,all_full=complete,all_match_original=all(matches.values()))
    results[str(workers)]=result
    m.atomic_json(out/'results.json',results)
    m.require(complete,'Incomplete benchmark coverage; inspect evidence')
    print(json.dumps(result,indent=2),flush=True)
results['speedup_8_vs_4']=results['4']['elapsed_seconds']/results['8']['elapsed_seconds']
m.atomic_json(out/'results.json',results)
print(json.dumps(results,indent=2),flush=True)
print('Output:',out,flush=True)
PY
