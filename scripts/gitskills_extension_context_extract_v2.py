"""Extract verified Python contexts for the 1,125-hash GitSkills extension; never execute them."""
import argparse
import csv
import hashlib
import json
import re
import sqlite3
from collections import defaultdict, Counter
from datetime import datetime, timezone
from pathlib import Path

# Identical source selection predicate to gitskills_codeql_pilot.py.
FILTER = """entry_type='file' AND lower(entry_name) LIKE '%.py'
AND content IS NOT NULL AND length(content)>0 AND instr(content,char(0))=0
AND substr(entry_name,1,2) <> '._' AND instr(entry_name,'/._')=0
AND substr(entry_name,1,9) <> '__MACOSX/' AND instr(entry_name,'/__MACOSX/')=0"""


def safe_path(root, name):
    parts = name.split('/')
    if any(not p or p in ('.', '..') or re.search(r'[\\<>:"|?*\x00-\x1f]', p)
           or p.endswith((' ', '.')) or re.match(r'^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)', p, re.I)
           for p in parts):
        raise ValueError('unsafe or Windows-incompatible path')
    target = root.joinpath(*parts)
    if not target.resolve().is_relative_to(root.resolve()):
        raise ValueError('path escapes source root')
    return target


def write_csv(path, rows, fields):
    with path.open('w', newline='', encoding='utf-8-sig') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--workspace', type=Path, default=Path(r'E:\GitSkillsResearch'))
    p.add_argument('--database', type=Path, default=Path(r'E:\agent_skills_release.db'))
    p.add_argument('--manifest', type=Path, required=True)
    p.add_argument('--sample', type=Path, required=True)
    a = p.parse_args()
    root = a.workspace.resolve() / 'reuse_analysis'
    manifest = a.manifest.resolve(strict=True)
    sample = a.sample.resolve(strict=True)
    db = a.database.resolve(strict=True)
    rep_meta = json.loads((manifest.parent / 'experiment.json').read_text(encoding='utf-8-sig'))
    audit_path = sample.parent / 'experiment.json'
    audit = json.loads(audit_path.read_text(encoding='utf-8-sig'))
    sample_hash = hashlib.sha256(sample.read_bytes()).hexdigest()
    if (rep_meta['status'] not in ('completed','review_required') or rep_meta['sample_sha256'] != sample_hash
        or audit['extension_sample_sha256'] != sample_hash
        or rep_meta['sample_audit_sha256'] != hashlib.sha256(audit_path.read_bytes()).hexdigest()
        or (db.stat().st_size, db.stat().st_mtime_ns) != (audit['database_size'], audit['database_mtime_ns'])):
        raise SystemExit('Representative metadata, sample checksum or dataset identity mismatch')
    with manifest.open(encoding='utf-8-sig', newline='') as f:
        candidates = list(csv.DictReader(f))
    expected = {'A': 375, 'B': 375, 'C': 375}
    if len(candidates) != sum(expected.values()) or len({r['entry_sha'] for r in candidates}) != sum(expected.values()) or {int(r['rank']) for r in candidates} != set(range(1,sum(expected.values())+1)):
        raise SystemExit('Expected 1125 unique hashes and ranks 1–1125; inspect manifest.')
    if Counter(r['reuse_group'] for r in candidates) != expected:
        raise SystemExit('Unexpected reuse group counts.')
    fields = ('reuse_group', 'entry_sha', 'occurrences', 'repositories', 'population_size', 'group_sample_size', 'seed')
    with sample.open(encoding='utf-8-sig', newline='') as f:
        sampled = list(csv.DictReader(f))
    if len(sampled) != sum(expected.values()) or {tuple(r[k] for k in fields) for r in sampled} != {tuple(r[k] for k in fields) for r in candidates}:
        raise SystemExit('Representative manifest does not match the selected sample.')
    for r in candidates:
        n = int(r['repositories'])
        expected_group = 'A' if n == 1 else 'B' if 2 <= n <= 10 else 'C' if 11 <= n <= 100 else 'D' if n > 100 else None
        if expected_group != r['reuse_group'] or not re.fullmatch('[0-9a-f]{40}', r['entry_sha']):
            raise SystemExit(f"Invalid group or hash for rank {r['rank']}")
    groups = defaultdict(list)
    missing = []
    for r in candidates:
        if r['status'] == 'no_verified_content' and r['hash_verified'].lower() == 'false' and r['error'] and not any(r[k] for k in ('source_repository','source_artifact','source_filename','extracted_path')):
            missing.append(dict(group='',repository='',artifact_path='',rank=r['rank'],reuse_group=r['reuse_group'],repositories=r['repositories'],entry_name='',entry_sha=r['entry_sha'],status='no_verified_content',error=r['error']))
            continue
        if r['status'] != 'extracted' or r['hash_verified'].lower() != 'true':
            raise SystemExit(f"Unexpected representative status: rank {r['rank']}")
        groups[r['source_repository'], r['source_artifact']].append(r)
    if (rep_meta['selected'] != len(candidates) or rep_meta['verified'] != len(candidates)-len(missing)
        or rep_meta['distinct_source_contexts'] != len(groups)
        or (rep_meta['status'] == 'completed') != (not missing)):
        raise SystemExit('Representative status/count mismatch')
    if not 1 <= len(groups) <= len(candidates):
        raise SystemExit("Invalid source context count")
    run = root / ('extension_context_' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ'))
    run.mkdir()
    (run / 'experiment.json').write_text(json.dumps({'database':str(db),'database_size':db.stat().st_size,'database_mtime_ns':db.stat().st_mtime_ns,'manifest':str(manifest),'manifest_sha256':hashlib.sha256(manifest.read_bytes()).hexdigest(),'filter':FILTER,'selection':'extension representative skill locations; strict Git blob SHA-1 and byte-size verification','sample':str(sample),'sample_sha256':hashlib.sha256(sample.read_bytes()).hexdigest(),'selected_hashes':len(candidates),'strata':dict(Counter(r['reuse_group'] for r in candidates)),'groups':len(groups),'sample_audit_sha256':hashlib.sha256(audit_path.read_bytes()).hexdigest(),'status':'started'},indent=2),encoding='utf-8')
    summary, files, targets = [], [], list(missing)
    selected_hashes = {r['entry_sha']:int(r['rank']) for r in candidates}
    with sqlite3.connect(db.as_uri()+'?mode=ro', uri=True) as con:
        con.execute('PRAGMA query_only=ON')
        con.execute('BEGIN')
        for i, ((repo, artifact), selected) in enumerate(sorted(groups.items()), 1):
            group = f'group_{i:04d}'
            source = run / group / 'source'
            source.mkdir(parents=True)
            meta = dict(group=group, repository=repo, artifact_path=artifact)
            # Count paths first to avoid exporting ambiguous case-insensitive duplicates.
            names = con.execute(f'SELECT entry_name FROM artifact_siblings WHERE repo_full_name=? AND artifact_path=? AND {FILTER}',(repo,artifact))
            counts = Counter(name.casefold() for (name,) in names)
            group_files = []
            for name, sha, size, content in con.execute(f'SELECT entry_name,entry_sha,entry_size,content FROM artifact_siblings WHERE repo_full_name=? AND artifact_path=? AND {FILTER} ORDER BY entry_name',(repo,artifact)):
                item = dict(**meta, entry_name=name, entry_sha=sha, entry_size=size, computed_git_sha='', exported_bytes='', selected_hash_rank=selected_hashes.get(sha,''), status='skipped', error='')
                try:
                    dest = safe_path(source,name)
                    if counts[name.casefold()] != 1:
                        raise ValueError('ambiguous case-insensitive path')
                    data = content.encode('utf-8') if isinstance(content,str) else content
                    if not isinstance(data,bytes):
                        raise ValueError('unexpected content type')
                    actual = hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
                    item.update(computed_git_sha=actual, exported_bytes=len(data))
                    if not isinstance(sha,str) or actual != sha.lower() or len(data) != size:
                        raise ValueError('Git blob hash or byte-size mismatch')
                    dest.parent.mkdir(parents=True,exist_ok=True)
                    with dest.open('xb') as f:
                        f.write(data)
                    item['status']='verified_written'
                except (ValueError,OSError,UnicodeError) as exc:
                    item['error']=str(exc)
                group_files.append(item)
            files.extend(group_files)
            written = {(r['entry_name'],r['entry_sha']) for r in group_files if r['status']=='verified_written'}
            group_targets = []
            for r in sorted(selected,key=lambda r:int(r['rank'])):
                ok = (r['source_filename'],r['entry_sha']) in written
                group_targets.append(dict(**meta, rank=r['rank'], reuse_group=r['reuse_group'], repositories=r['repositories'], entry_name=r['source_filename'], entry_sha=r['entry_sha'], status='verified_in_context' if ok else 'missing_or_unverified', error='' if ok else 'Representative not verified in context'))
            targets.extend(group_targets)
            n = sum(r['status']=='verified_in_context' for r in group_targets)
            summary.append(dict(**meta, eligible_files=len(group_files), verified_files=len(written), skipped_files=len(group_files)-len(written), selected_files=len(selected), selected_verified=n, status='ready' if n==len(selected) and len(written)==len(group_files) else 'review_required'))
            print(f'{group} | {repo} | source verified {len(written)}/{len(group_files)} | selected verified {n}/{len(selected)}',flush=True)
            # Save after every group so completed results remain available.
            write_csv(run/'group_summary.csv',summary,list(summary[0]))
            if files:
                write_csv(run/'context_file_manifest.csv',files,list(files[0]))
            write_csv(run/'selected_file_mapping.csv',targets,list(targets[0]))
    print('\nContext groups:',len(summary))
    print('Verified contextual Python file records:',sum(r['verified_files'] for r in summary))
    print('Skipped contextual records:',sum(r['skipped_files'] for r in summary))
    print('Selected representatives verified in context:',sum(r['selected_verified'] for r in summary),f'/ {len(candidates)}')
    for stratum in expected:
        subset = [r for r in targets if r['reuse_group'] == stratum]
        print(f"Stratum {stratum}: {sum(r['status']=='verified_in_context' for r in subset)}/{len(subset)} selected representatives verified")
    print('Groups requiring review:',sum(r['status']!='ready' for r in summary))
    print('Output:',run)
    meta_path = run / 'experiment.json'
    meta = json.loads(meta_path.read_text(encoding='utf-8'))
    if len(summary)!=len(groups) or len(targets)!=len(candidates):
        raise SystemExit('Incomplete extraction; do not scan')
    for name, path in [('representative_provenance.csv',manifest),('rejected_candidates.csv',manifest.parent/'rejected_candidates.csv')]:
        (run/name).write_bytes(path.read_bytes())
    ready_count = sum(r['status']=='ready' for r in summary)
    meta.update(status='completed_with_documented_exclusions' if missing or ready_count!=len(groups) else 'completed', file_records=len(files), verified_files=sum(r['verified_files'] for r in summary), missing_representatives=len(missing), ready_groups=ready_count, excluded_groups=len(groups)-ready_count, manifest_sha256s={n:hashlib.sha256((run/n).read_bytes()).hexdigest() for n in ('group_summary.csv','context_file_manifest.csv','selected_file_mapping.csv','representative_provenance.csv','rejected_candidates.csv')})
    meta_path.write_text(json.dumps(meta,indent=2),encoding='utf-8')
    print('Representatives without verified source:',len(missing))
    print('Ready groups:',ready_count,'| Excluded incomplete groups:',len(groups)-ready_count)

if __name__=='__main__':
    main()
