#!/bin/bash
#SBATCH --job-name=gitskills_grouped_scale
#SBATCH --partition=short
#SBATCH --cpus-per-task=16
#SBATCH --mem=64G
#SBATCH --time=04:00:00
#SBATCH --output=logs/grouped_scale_%j.log
set -euo pipefail
module load apps/anaconda3/2024.10/bin
cd "$HOME/gitskills"
python -u - "${1:-100}" <<'PY'
import csv, importlib.util, json, os, random, re, subprocess, sys, time
from collections import Counter
from pathlib import Path

root = Path.cwd()
context = root/'data/extension_context_20261207T121823_974412Z'
previous = root/'data/extension_scan_20261207T121823_974412Z'
parallel = root/'data/parallel_benchmark_203992'
sample = root/'data/extension_sample.csv'
scanner = root/'scripts/gitskills_extension_scan_enucc_v2.py'
cli = str((root/'tools/codeql/codeql').resolve(strict=True))
spec = importlib.util.spec_from_file_location('existing_scanner', scanner)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
def load(p):
    return json.loads(p.read_text(encoding='utf-8-sig'))
version = subprocess.check_output([cli,'version'], text=True)
m.require(m.version_ok(version),'CodeQL version mismatch')
old = load(previous/'experiment.json')
ref = load(parallel/'experiment.json')
timing = load(parallel/'results.json')
m.require(old['scanner_sha256']==ref['scanner_sha256']==m.digest(scanner),'Scanner mismatch')
m.require(old['query_pack']==ref['query_pack']==m.PACK,'Query pack mismatch')
m.require(m.digest(previous/'experiment.json')==ref['original_experiment_sha256'],'Original configuration changed')
for name, expected in old['manifest_sha256'].items():
    m.require(m.digest(context/name)==expected,'Original manifest changed: '+name)
m.require(m.digest(sample)==old['sample_sha256'],'Sample changed')
m.require(m.digest(previous/'findings.csv')==ref['original_findings_sha256'],'Original findings changed')
m.require(m.digest(previous/'group_summary.csv')==ref['original_group_summary_sha256'],'Original group summary changed')
for w in ('4','8'):
    m.require(timing[w]['all_full'] and timing[w]['all_match_original'] and timing[w]['completed_full_groups']==16,'Parallel benchmark was not fully successful')
groups, by_group, selected, targets = m.load_context(context,sample)
n = int(sys.argv[1])
m.require(n in (100,500,1000),'Choose 100, 500 or 1000 contexts')
old_rows = m.read_csv(previous/'group_summary.csv')
old_groups = {r['group']:r for r in old_rows}
m.require(len(old_groups)==len(old_rows),'Duplicate baseline group')
all_findings = m.read_csv(previous/'findings.csv')
counts = Counter(r['group'] for r in all_findings)
eligible = sorted(g['group'] for g in groups if g['status']=='ready' and old_groups[g['group']]['status']=='completed' and old_groups[g['group']]['coverage_status']=='full' and int(old_groups[g['group']]['unmapped_alerts'])==0)
m.require(len(eligible)>=n,'Not enough eligible contexts')
for gid in eligible:
    m.require(counts[gid]==int(old_groups[gid]['alerts']),'Baseline alert count mismatch: '+gid)
# Enrich for positive contexts to exercise alert preservation; not a prevalence sample.
# Prefer contexts not used in the 16-context benchmark within each pool.
prior = set(ref['selected_groups'])
rng = random.Random(48)
def ordered(pool):
    fresh = sorted(set(pool)-prior); used=sorted(set(pool)&prior)
    rng.shuffle(fresh); rng.shuffle(used)
    return fresh+used
positive = ordered([g for g in eligible if counts[g]>0])
negative = ordered([g for g in eligible if counts[g]==0])
npos = min(len(positive), max(round(n*0.30),n-len(negative)))
chosen = sorted(positive[:npos]+negative[:n-npos])
m.require(len(chosen)==len(set(chosen))==n,'Selection count mismatch')
chosen_set=set(chosen)
files = [f for gid in chosen for f in by_group[gid]]
old_findings = [f for f in all_findings if f['group'] in chosen_set]
print(f'Selected {n} contexts: {npos} previously positive, {n-npos} previously zero-alert; {len(old_findings)} baseline alerts',flush=True)
threads=int(os.environ['SLURM_CPUS_PER_TASK'])
job=os.environ['SLURM_JOB_ID']
out=root/'data'/('grouped_scale_'+str(n)+'_'+job)
scratch=Path('/mnt/scratch/users')/os.environ['USER']/'gitskills'/('grouped_scale_'+str(n)+'_'+job)
out.mkdir(); scratch.mkdir()
source=scratch/'source'; source.mkdir()
db=scratch/'db'; report=out/'results.sarif'
meta=dict(method='one database containing skill contexts in distinct top-level directories',selection_seed=48,selection_design='approximately 30 percent previously positive where available; not a prevalence sample',eligible_contexts=len(eligible),selected_contexts=n,selected_positive_contexts=npos,selected_zero_alert_contexts=n-npos,prior_benchmark_overlap=len(chosen_set & prior),groups=chosen,expected_files=len(files),threads=threads,codeql_version=version,query_pack=m.PACK,build_mode='none',original_experiment_sha256=m.digest(previous/'experiment.json'),parallel_experiment_sha256=m.digest(parallel/'experiment.json'),parallel_results_sha256=m.digest(parallel/'results.json'),baseline_findings_sha256=m.digest(previous/'findings.csv'),source_manifest_sha256=m.digest(context/'context_file_manifest.csv'),scanner_sha256=m.digest(scanner),scratch=str(scratch),note='Grouped imports and data flow may differ. Matching mapped signatures does not establish semantic equivalence.')
m.atomic_json(out/'experiment.json',meta)
started=time.perf_counter()
by_name={}
manifest=[]
for f in files:
    gid=f['group']; name=f['entry_name']; rel=gid+'/'+name
    data=m.safe_path(context/gid/'source',name).read_bytes()
    m.require(len(data)==int(f['entry_size']) and m.blob_sha(data)==f['entry_sha'],'Source integrity mismatch: '+rel)
    dest=m.safe_path(source,rel); dest.parent.mkdir(parents=True,exist_ok=True)
    m.require(rel.casefold() not in by_name,'Duplicate path: '+rel)
    with dest.open('xb') as stream: stream.write(data)
    by_name[rel.casefold()]=f
    manifest.append(dict(group=gid,entry_name=name,entry_sha=f['entry_sha'],entry_size=f['entry_size'],grouped_path=rel))
m.atomic_csv(out/'grouped_manifest.csv',manifest,['group','entry_name','entry_sha','entry_size','grouped_path'])
print('Verified files:',len(files),flush=True)
rc, create=m.run_command([cli,'database','create',str(db),'--language=python',f'--source-root={source}','--build-mode=none',f'--threads={threads}'],out/'create.log',out)
m.require(rc==0,'Grouped database creation failed; inspect create.log')
rc, analyze=m.run_command([cli,'database','analyze',str(db),m.PACK,'--format=sarif-latest',f'--output={report}',f'--threads={threads}'],out/'analyze.log',out)
m.require(rc==0,'Grouped database analysis failed; inspect analyze.log')
coverage=re.findall(r'CodeQL scanned (\d+) out of (\d+) Python files',(out/'analyze.log').read_text(encoding='utf-8',errors='replace'))
full=len(coverage)==1 and tuple(map(int,coverage[0]))==(len(files),len(files))
runs=load(report)['runs']; m.require(bool(runs),'Missing SARIF runs')
m.require(not any(i.get('executionSuccessful') is False for run in runs for i in run.get('invocations',[])),'Unsuccessful SARIF invocation')
findings=[]
for ri,run in enumerate(runs):
    for j,result in enumerate(run.get('results',[])):
        loc=(result.get('locations') or [{}])[0].get('physicalLocation',{})
        al=loc.get('artifactLocation',{}); uri,_=m.location_uri(al,run)
        f=m.map_location(al,run,source,by_name)
        findings.append(dict(group=f['group'] if f else '',entry_name=f['entry_name'] if f else '',entry_sha=f['entry_sha'] if f else '',rule_id=result.get('ruleId',''),start_line=loc.get('region',{}).get('startLine',''),message=result.get('message',{}).get('text',''),uri=uri or '',sarif_run_index=ri,sarif_result_index=j))
fields=['group','entry_name','entry_sha','rule_id','start_line','message','uri','sarif_run_index','sarif_result_index']
m.atomic_csv(out/'findings.csv',findings,fields)
def signature(rows):
    return Counter(tuple(str(r.get(k) or '') for k in ('group','entry_name','entry_sha','rule_id','start_line')) for r in rows)
a=signature(old_findings); b=signature(findings)
differences=[]
for label,delta in [('missing_from_grouped',a-b),('additional_in_grouped',b-a)]:
    for key,count in sorted(delta.items()):
        differences.append(dict(zip(('group','entry_name','entry_sha','rule_id','start_line'),key),difference=label,count=count))
m.atomic_csv(out/'differences.csv',differences,['group','entry_name','entry_sha','rule_id','start_line','difference','count'])
per_group=[]
for gid in chosen:
    x=signature([r for r in old_findings if r['group']==gid]); y=signature([r for r in findings if r['group']==gid])
    per_group.append(dict(group=gid,expected_files=len(by_group[gid]),original_alerts=sum(x.values()),grouped_alerts=sum(y.values()),signature_matches=x==y))
m.atomic_csv(out/'group_comparison.csv',per_group,['group','expected_files','original_alerts','grouped_alerts','signature_matches'])
unmapped=sum(not r['group'] for r in findings)
source_unchanged=all(m.blob_sha(m.safe_path(source,r['grouped_path']).read_bytes())==r['entry_sha'] for r in manifest)
elapsed=time.perf_counter()-started
summary=dict(expected_files=len(files),coverage_reported=coverage,full_coverage=full,source_unchanged=source_unchanged,original_alerts=len(old_findings),grouped_alerts=len(findings),unmapped_alerts=unmapped,matching_group_signatures=sum(r['signature_matches'] for r in per_group),missing_alerts=sum((a-b).values()),additional_alerts=sum((b-a).values()),all_signatures_match=a==b,passes_benchmark=full and source_unchanged and unmapped==0 and a==b,create_seconds=create,analyze_seconds=analyze,elapsed_seconds=round(elapsed,3),selected_contexts=n,selected_positive_contexts=npos,selected_zero_alert_contexts=n-npos,prior_benchmark_overlap=len(chosen_set & prior),files_per_second=round(len(files)/elapsed,3),contexts_per_second=round(n/elapsed,3),output_sha256={name:m.digest(out/name) for name in ('experiment.json','grouped_manifest.csv','create.log','analyze.log','results.sarif','findings.csv','differences.csv','group_comparison.csv')})
m.atomic_json(out/'results.json',summary)
print(json.dumps(summary,indent=2),flush=True)
print('Output:',out,flush=True)
m.require(summary['passes_benchmark'],'Grouped validation failed; inspect differences and coverage before scaling')
# Retain grouped DB and source on private scratch for inspection; do not overwrite prior experiments.
PY
