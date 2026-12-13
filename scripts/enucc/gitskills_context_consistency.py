"""Read-only comparison of identical Python hashes across scanned repositories."""
import argparse, csv, hashlib, json
from collections import Counter, defaultdict
from pathlib import Path
from datetime import datetime, timezone


def read(p):
    with p.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def write(p, rows, fields):
    with p.open('w', encoding='utf-8', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def analyze(context, scan, out):
    config = json.loads((scan/'experiment.json').read_text(encoding='utf-8-sig'))
    for name, expected in config['manifest_sha256'].items():
        require(sha(context/name) == expected, 'Manifest checksum mismatch: '+name)
    require(config['query_pack']=='codeql/python-queries@1.9.2', 'Unexpected query pack')
    groups = read(scan/'group_summary.csv')
    findings = read(scan/'findings.csv')
    manifest = read(context/'context_file_manifest.csv')
    require(len(groups)==config['groups'] and len({g['group'] for g in groups})==len(groups), 'Group count mismatch')
    require(all(g['status'] not in ('pending','failed') for g in groups), 'Scan incomplete')
    ready = {g['group']:g for g in groups if g['status']=='completed' and g['coverage_status']=='full' and int(g['unmapped_alerts'])==0}
    records = {}
    for f in manifest:
        if f['group'] not in ready or f['status']!='verified_written':
            continue
        g=ready[f['group']]
        require(f['repository']==g['repository'] and f['artifact_path']==g['artifact_path'], 'Context mismatch')
        require(f['computed_git_sha']==f['entry_sha'] and int(f['exported_bytes'])==int(f['entry_size']), 'Manifest source verification mismatch')
        k=(f['group'],f['entry_name'],f['entry_sha'])
        require(k not in records, 'Duplicate file record')
        records[k]=f
    counts=Counter(k[0] for k in records)
    require(all(counts[gid]==int(g['file_records'])==int(g['coverage_scanned'])==int(g['coverage_reported_total']) for gid,g in ready.items()), 'Coverage mismatch')
    alerts=defaultdict(Counter); seen=set(); group_alerts=Counter()
    for f in findings:
        if f['group'] not in ready:
            continue
        k=(f['group'],f['entry_name'],f['entry_sha'])
        require(k in records and f['repository']==records[k]['repository'] and f['artifact_path']==records[k]['artifact_path'], 'Unmatched finding')
        rid=(f['group'],f['attempt'],f['sarif_run_index'],f['sarif_result_index'])
        require(rid not in seen and f['attempt']==ready[f['group']]['attempt'] and bool(f['rule_id']), 'Finding identity mismatch')
        seen.add(rid); alerts[k][f['rule_id']]+=1; group_alerts[f['group']]+=1
    require(all(group_alerts[gid]==int(g['alerts']) for gid,g in ready.items()), 'Alert count mismatch')
    by_hash=defaultdict(list)
    for k,f in records.items():
        by_hash[k[2]].append((k,f,tuple(sorted(alerts[k].items()))))
    summary=[]; occurrences=[]
    for h, rows in sorted(by_hash.items()):
        repos={f['repository'] for _,f,_ in rows}
        if len(repos)<2:
            continue
        by_sig=defaultdict(set); by_presence=defaultdict(set)
        for k,f,sig in rows:
            by_sig[sig].add(f['repository']); by_presence[bool(sig)].add(f['repository'])
            occurrences.append(dict(entry_sha=h,group=k[0],repository=f['repository'],artifact_path=f['artifact_path'],entry_name=k[1],alerts=sum(n for _,n in sig),rule_counts=json.dumps(dict(sig),sort_keys=True)))
        # With two or more repos, differing signatures imply at least one cross-repo difference.
        discordant=len(by_sig)>1
        presence_diff=len(by_presence)>1
        summary.append(dict(entry_sha=h,repositories=len(repos),occurrences=len(rows),positive_occurrences=sum(bool(s) for _,_,s in rows),distinct_rule_count_signatures=len(by_sig),status='different_alert_presence' if presence_diff else 'different_rule_counts' if discordant else 'same_positive_rule_counts' if True in by_presence else 'all_zero_alerts'))
    out.mkdir(exist_ok=False)
    write(out/'hash_summary.csv',summary,['entry_sha','repositories','occurrences','positive_occurrences','distinct_rule_count_signatures','status'])
    write(out/'occurrences.csv',occurrences,['entry_sha','group','repository','artifact_path','entry_name','alerts','rule_counts'])
    stats=dict(completed_full_mapped_contexts=len(ready),excluded_contexts=len(groups)-len(ready),eligible_file_occurrences=len(records),distinct_hashes_in_eligible_contexts=len(by_hash),cross_repo_repeated_hashes=len(summary),cross_repo_file_occurrences=len(occurrences),outcomes=dict(Counter(r['status'] for r in summary)),input_sha256={str(p):sha(p) for p in (scan/'experiment.json',scan/'group_summary.csv',scan/'findings.csv',context/'context_file_manifest.csv')},script_sha256=sha(Path(__file__)),output_sha256={n:sha(out/n) for n in ('hash_summary.csv','occurrences.csv')},note='Existing selected contexts only; comparison of mapped rule-count signatures, not proof of vulnerability or context causation.')
    (out/'summary.json').write_text(json.dumps(stats,indent=2),encoding='utf-8')
    print(json.dumps(stats,indent=2)); print('Output:',out)
    return stats


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--context',type=Path,required=True)
    p.add_argument('--scan',type=Path,required=True)
    p.add_argument('--output',type=Path,default=None)
    a=p.parse_args()
    out=a.output or a.scan.parent/('context_consistency_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ'))
    analyze(a.context,a.scan,out)
