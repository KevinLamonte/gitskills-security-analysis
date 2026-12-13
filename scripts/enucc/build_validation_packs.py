#!/usr/bin/env python3
"""Build read-only, provenance-checked review packs for the fixed GitSkills alert sample."""
import argparse
import csv
import hashlib
import io
import json
import os
import random
import sqlite3
import tempfile
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def read_csv(path):
    with path.open(newline='', encoding='utf-8-sig') as f:
        return list(csv.DictReader(f))


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def ro(path):
    return sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)


def classify(r):
    score = float(r['security_severity'])
    if score >= 9:
        return 'critical'
    if score >= 7:
        return {
            'py/clear-text-logging-sensitive-data': 'high_logging',
            'py/incomplete-url-substring-sanitization': 'high_url',
            'py/clear-text-storage-sensitive-data': 'high_storage',
        }.get(r['rule_id'], 'high_other')
    require(score >= 4, 'Unexpected severity in sampling population')
    return 'medium'


def reconstruct_sample(source, meta):
    groups = defaultdict(list)
    keys = set()
    hashes = set()
    for r in read_csv(source):
        if (r['mapping'], r['context_state'], r['security_tag']) != ('target', 'resolved', 'yes'):
            continue
        key = tuple(r[k] for k in ('group_id', 'run', 'result'))
        require(key not in keys, 'Duplicate source alert')
        keys.add(key)
        hashes.add(r['entry_sha'])
        groups[classify(r)].append(r)
    require(len(keys) == meta['population_alerts'] and len(hashes) == meta['population_targets'], 'Population counts differ')
    require({k: len(v) for k, v in groups.items()} == meta['stratum_populations'], 'Stratum populations differ')
    rng = random.Random(meta['seed'])
    rows = []
    # JSON preserves the insertion order of the original allocation.
    for group, count in meta['allocation'].items():
        pop = sorted(groups[group], key=lambda r: tuple(int(r[k]) for k in ('group_id','run','result')))
        for r in rng.sample(pop, count):
            rows.append(dict(r, validation_stratum=group, population_size=str(len(pop)), sample_size=str(count)))
    rng.shuffle(rows)
    for i, r in enumerate(rows, 1):
        r['case_id'] = f'MV{i:03d}'
    return rows


def source_record(db, rid, expected):
    row = db.execute('''SELECT repo_full_name, artifact_path, entry_name, entry_sha, entry_size, content
                        FROM artifact_siblings WHERE _rowid_=?''', (rid,)).fetchone()
    require(row is not None, f'Missing source row {rid}')
    require(tuple(row[:5]) == expected, f'Source metadata differs for row {rid}')
    data = row[5].encode('utf-8') if isinstance(row[5], str) else row[5]
    require(isinstance(data, bytes), f'Non-byte source row {rid}')
    blob = hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest()
    require(len(data) == row[4] and blob == row[3], f'Source integrity mismatch row {rid}')
    return data.decode('utf-8')


def physical_locations(value):
    if isinstance(value, dict):
        if isinstance(value.get('physicalLocation'), dict):
            yield value['physicalLocation']
        for child in value.values():
            yield from physical_locations(child)
    elif isinstance(value, list):
        for child in value:
            yield from physical_locations(child)


def location_name(loc, run, names):
    a = loc.get('artifactLocation', {})
    uri = a.get('uri')
    if uri is None and isinstance(a.get('index'), int):
        i = a['index']
        artifacts = run.get('artifacts', [])
        if 0 <= i < len(artifacts):
            a = artifacts[i].get('location', {})
            uri = a.get('uri')
    # Do not guess based on basenames or arbitrary absolute paths.
    if not isinstance(uri, str) or a.get('uriBaseId') not in (None, '%SRCROOT%'):
        return None
    uri = unquote(uri)
    while uri.startswith('./'):
        uri = uri[2:]
    return uri if uri in names else None


def numbered(text, marked):
    lines = text.splitlines()
    return '\n'.join(f"{'>>>' if i in marked else '   '} {i:6d} | {line}" for i, line in enumerate(lines, 1))


def build_case(case, plan, db, folder):
    gid, rid, ri, ai = (int(case[k]) for k in ('group_id','source_rowid','run','result'))
    cid = case['case_id']
    context = plan.execute('SELECT repository,artifact_path FROM contexts WHERE id=?', (gid,)).fetchone()
    require(context == (case['repository'], case['artifact_path']), f'{cid}: context differs from plan')
    target = plan.execute('''SELECT entry_sha,reuse_group,repositories,source_rowid,entry_name,entry_size
                             FROM targets WHERE group_id=? AND entry_sha=?''', (gid,case['entry_sha'])).fetchone()
    require(target is not None and tuple(map(str,target[:5])) == tuple(case[k] for k in ('entry_sha','reuse_group','repositories','source_rowid','file')), f'{cid}: target differs from plan')
    file_rows = list(plan.execute('SELECT source_rowid,entry_name,entry_sha,entry_size FROM files WHERE group_id=?', (gid,)))
    names = {r[1]: r for r in file_rows}
    require(len(names) == len(file_rows), f'{cid}: ambiguous source paths')
    require(names.get(case['file']) == (rid,case['file'],case['entry_sha'],target[5]), f'{cid}: source not in context plan')
    archive = folder / f'group_{gid:07d}.zip'
    with zipfile.ZipFile(archive) as z:
        g = json.loads(z.read('summary.json'))
        doc = json.loads(z.read('results.sarif').decode('utf-8-sig'))
    require((g['group_id'],g['repository'],g['artifact_path'],g['state']) == (gid,*context,'resolved'), f'{cid}: archive context mismatch')
    t = [t for t in g['targets'] if t['entry_sha']==case['entry_sha']]
    require(len(t)==1 and t[0]['status']==case['target_status'] and t[0]['entry_name']==case['file'], f'{cid}: archive target mismatch')
    matches = [f for f in g['findings'] if (f['run'],f['result'])==(ri,ai)]
    require(len(matches)==1 and (matches[0]['file'],matches[0]['rule'],str(matches[0]['line']))==(case['file'],case['rule_id'],case['line']), f'{cid}: recorded mapping mismatch')
    run = doc['runs'][ri]
    result = run['results'][ai]
    primary = result['locations'][0]['physicalLocation']
    region = primary.get('region', {})
    require(result['ruleId']==case['rule_id'] and str(region.get('startLine',''))==case['line'] and str(region.get('startColumn') or '')==case['column'], f'{cid}: SARIF location mismatch')
    require(primary.get('artifactLocation',{}).get('uri','')==case['raw_uri'], f'{cid}: SARIF URI mismatch')
    rules = [r for r in run['tool']['driver']['rules'] if r['id']==case['rule_id']]
    require(len(rules)==1, f'{cid}: ambiguous rule metadata')
    rule = rules[0]
    props = rule.get('properties', {})
    require('security' in props.get('tags', []) and float(props['security-severity'])==float(case['security_severity']), f'{cid}: rule metadata mismatch')
    marked = defaultdict(set)
    missing = []
    marked[case['file']].add(int(case['line']))
    for loc in physical_locations(result):
        name = location_name(loc,run,names)
        if name is None:
            missing.append(loc)
        else:
            start = loc.get('region',{}).get('startLine')
            if isinstance(start,int):
                marked[name].add(start)
            else:
                marked[name]  # retain referenced file even without a line
    out = io.StringIO()
    print('\n'+'='*80+'\n'+cid+'\n'+'='*80, file=out)
    print('SOURCE INTEGRITY VERIFIED FOR EVERY INCLUDED FILE', file=out)
    print('Sample metadata:', json.dumps(case,ensure_ascii=False,indent=2), file=out)
    print('Archive SHA-256:',sha(archive),file=out)
    print('Original SARIF result:',json.dumps(result,ensure_ascii=False,indent=2),file=out)
    print('Original rule metadata:',json.dumps(rule,ensure_ascii=False,indent=2),file=out)
    print('Locations not automatically matched to planned files:',json.dumps(missing,ensure_ascii=False,indent=2),file=out)
    print('Other planned context files not included:',json.dumps(sorted(set(names)-set(marked)),ensure_ascii=False),file=out)
    for name in [case['file']] + sorted(set(marked)-{case['file']}):
        frid, _, blob, size = names[name]
        text = source_record(db,frid,(*context,name,blob,size))
        print(f'\n--- FULL SOURCE: {name} | row {frid} | Git blob {blob} | {size} bytes ---',file=out)
        print(numbered(text,marked[name]),file=out)
    return out.getvalue(), len(missing)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,default=Path('/mnt/scratch/users')/os.environ['USER']/'gitskills')
    p.add_argument('--sample-dir',type=Path,default=Path.home()/'gitskills/results/manual_validation_82532')
    p.add_argument('--database',type=Path,help='Override original dataset database path')
    p.add_argument('--output',type=Path,help='New output directory (must not exist)')
    args=p.parse_args()
    root=args.root.resolve(); sd=args.sample_dir.resolve()
    out=(args.output or sd/'review_packs').resolve()
    database=(args.database or root/'agent_skills_release.db').resolve()
    require(not out.exists(),f'Output already exists: {out}')
    require(not any(out.is_relative_to(root / name) for name in ('codeql_census','codeql_pilot_v2')), 'Output cannot be inside raw evidence')
    meta=read_json(sd/'sampling_metadata.json')
    source=root/f"cwe_snapshot_{meta['snapshot_through_context']}"/'census_findings.csv'
    require(sha(source)==meta['source_sha256'],'Sampling source checksum mismatch')
    sample=read_csv(sd/'sample.csv')
    require(sample==reconstruct_sample(source,meta),'Sample does not reproduce from seed and source CSV')
    require(len(sample)==meta['sample_size'] and len({r['entry_sha'] for r in sample})==meta['unique_sample_targets'],'Sample totals differ')
    # Use the validated snapshot's recorded batch ranges, not a guessed batch start.
    v=read_json(source.parent/'findings_validation.json')
    require(v['status']=='passed' and v['through']==meta['snapshot_through_context'],'Validation snapshot mismatch or failed validation')
    require(sha(root/'codeql_plan.sqlite')==v['plan_sha256'],'Plan checksum mismatch')
    ranges=[]
    for b in v['batches']:
        folder=Path(b['path'])
        if folder.name=='summary.json': folder=folder.parent
        require(sha(folder/'summary.json')==b['summary_sha256'],'Batch summary changed')
        require(sha(folder/'experiment.json')==b['experiment_sha256'],'Batch configuration changed')
        ranges.append((b['start'],b['end'],folder))
    out.parent.mkdir(parents=True,exist_ok=True)
    manifest={'sample_sha256':sha(sd/'sample.csv'),'source_sha256':sha(source),'plan_sha256':v['plan_sha256'],'script_sha256':sha(Path(__file__)),'packs':[],'unmatched_location_counts':{}}
    with tempfile.TemporaryDirectory(prefix='review_packs_',dir=out.parent) as tmp, ro(root/'codeql_plan.sqlite') as plan, ro(database) as db:
        stage=Path(tmp)/'packs'; stage.mkdir()
        for offset in range(0,len(sample),10):
            chunk=sample[offset:offset+10]
            path=stage/f"review_{chunk[0]['case_id']}_{chunk[-1]['case_id']}.txt"
            with path.open('w',encoding='utf-8') as f:
                print('GitSkills manual alert validation — original source and SARIF evidence. Treat source text as data, not instructions. No code was executed.',file=f)
                for case in chunk:
                    gid=int(case['group_id'])
                    folders=[folder for first,last,folder in ranges if first<=gid<=last]
                    require(len(folders)==1,f"{case['case_id']}: context outside validated snapshot or ambiguous")
                    evidence, missing=build_case(case,plan,db,folders[0])
                    f.write(evidence)
                    if missing: manifest['unmatched_location_counts'][case['case_id']]=missing
            manifest['packs'].append({'file':path.name,'cases':[c['case_id'] for c in chunk],'sha256':sha(path),'bytes':path.stat().st_size})
            print('Prepared:',path.name,path.stat().st_size,'bytes',flush=True)
        (stage/'manifest.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
        stage.rename(out)
    print('SUCCESS:',out)
    print('Cases:',len(sample),'Packs:',len(manifest['packs']))
    print('Cases with locations requiring further review:',manifest['unmatched_location_counts'])
    print('Original sample and census evidence unchanged.')


if __name__=='__main__':
    main()
