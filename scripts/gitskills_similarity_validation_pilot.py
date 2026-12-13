"""Create a deterministic, read-only manual-validation pilot for init_skill.py."""
import argparse
import csv
import difflib
import hashlib
import io
import json
import random
import sqlite3
import sys
import tokenize
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

SKILL = 'skill-creator'
FILENAME = 'scripts/init_skill.py'
SEED = 46
ALLOCATION = {'1.00': 5, '0.90-<1.00': 10, '0.70-<0.90': 5,
              '0.50-<0.70': 5, '<0.50': 5}


def band(score):
    if not 0 <= score <= 1:
        raise ValueError('Similarity outside [0,1]')
    if score == 1: return '1.00'
    if score >= .9: return '0.90-<1.00'
    if score >= .7: return '0.70-<0.90'
    if score >= .5: return '0.50-<0.70'
    return '<0.50'


def git_sha(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest()


def source_text(data):
    encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
    return data.decode(encoding)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database', type=Path, required=True)
    parser.add_argument('--similarity', type=Path, required=True)
    args = parser.parse_args()
    db = args.database.resolve(strict=True)
    inp = args.similarity.resolve(strict=True)
    raw = inp.read_bytes()
    rows = list(csv.DictReader(io.StringIO(raw.decode('utf-8-sig'))))
    if len(rows) != 359 or len({r['candidate_sha'] for r in rows}) != 359:
        raise ValueError('Expected 359 distinct candidate rows from the feasibility experiment')
    refs = {r['reference_sha'] for r in rows}
    if len(refs) != 1 or refs & {r['candidate_sha'] for r in rows}:
        raise ValueError('Invalid reference membership')
    ref = next(iter(refs))
    buckets = defaultdict(list)
    for row in rows:
        shared, union = int(row['shared_fivegrams']), int(row['union_fivegrams'])
        score = float(row['similarity'])
        if union <= 0 or shared < 0 or shared > union or abs(score - shared / union) > 1e-12:
            raise ValueError('Inconsistent similarity score')
        buckets[band(score)].append(row)
    rng = random.Random(SEED)
    picked = []
    for label, n in ALLOCATION.items():
        picked.extend((label, r) for r in rng.sample(sorted(buckets[label], key=lambda x: x['candidate_sha']), n))
    hashes = sorted({ref} | {r['candidate_sha'] for _, r in picked})
    marks = ','.join('?' for _ in hashes)
    sql = f'''SELECT s.entry_sha, s.repo_full_name, s.artifact_path, s.entry_size, s.content
    FROM artifact_siblings s JOIN artifacts a
      ON s.repo_full_name = a.repo_full_name AND s.artifact_path = a.path
    WHERE a.name = ? AND s.entry_name = ? AND s.entry_type = 'file'
      AND s.content_fetched = 1 AND s.content IS NOT NULL AND LENGTH(s.content) > 0
      AND s.entry_sha IS NOT NULL AND TRIM(s.entry_sha) != '' AND s.entry_size > 0
      AND INSTR(s.content, CHAR(0)) = 0 AND s.entry_sha IN ({marks})
    ORDER BY s.entry_sha, s.repo_full_name, s.artifact_path'''
    versions = {}
    contexts = defaultdict(set)
    rejected = 0
    with sqlite3.connect(db.as_uri() + '?mode=ro', uri=True) as con:
        con.execute('PRAGMA query_only=ON')
        for sha, repo, artifact, size, content in con.execute(sql, [SKILL, FILENAME, *hashes]):
            data = content.encode('utf-8') if isinstance(content, str) else content
            if not isinstance(data, bytes) or len(data) != size or git_sha(data) != sha:
                rejected += 1
                continue
            if repo is None or artifact is None:
                raise ValueError('Missing source location for a verified record')
            versions[sha] = data
            contexts[sha].add((repo, artifact))
    if set(versions) != set(hashes):
        raise ValueError('Missing verified source for at least one sampled hash')
    records = []
    for i, (label, row) in enumerate(picked, 1):
        sha = row['candidate_sha']
        if len({x[0] for x in contexts[ref]}) != int(row['reference_repositories']) or len({x[0] for x in contexts[sha]}) != int(row['candidate_repositories']):
            raise ValueError('Verified repository counts differ from similarity experiment')
        locations = next(((a, b) for a in sorted(contexts[ref]) for b in sorted(contexts[sha]) if a[0] != b[0]), None)
        if locations is None:
            raise ValueError('No cross-repository comparison for ' + sha)
        a, b = locations
        case = f'pair_{i:03d}'
        text_a, text_b = source_text(versions[ref]), source_text(versions[sha])
        diff = '\n'.join(difflib.unified_diff(text_a.splitlines(), text_b.splitlines(), fromfile=f'{a[0]}:{a[1]}:{FILENAME}', tofile=f'{b[0]}:{b[1]}:{FILENAME}', lineterm=''))
        record = dict(case=case, similarity_band=label, skill_name=SKILL, filename=FILENAME, **row,
                      reference_repository=a[0], reference_artifact=a[1], candidate_repository=b[0], candidate_artifact=b[1],
                      diff_file=f'diffs/{case}.diff', textual_line_diff_present=bool(diff),
                      validation_status='pending', reviewer_classification='', reviewer_notes='')
        records.append((record, diff))
    out = inp.parent / ('validation_pilot_' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ'))
    out.mkdir()
    (out / 'diffs').mkdir()
    for record, diff in records:
        (out / record['diff_file']).write_text(diff + '\n' if diff else '', encoding='utf-8')
    with (out / 'validation_pairs.csv').open('w', encoding='utf-8-sig', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(records[0][0]))
        writer.writeheader()
        writer.writerows(r for r, _ in records)
    meta = dict(skill=SKILL, filename=FILENAME, seed=SEED, allocation=ALLOCATION,
                band_population={k:len(v) for k,v in buckets.items()}, reference_sha=ref,
                input=str(inp), input_sha256=hashlib.sha256(raw).hexdigest(), database=str(db),
                database_size=db.stat().st_size, database_mtime_ns=db.stat().st_mtime_ns,
                python=sys.version, script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                rejected_source_records=rejected, selection='random without replacement within similarity bands, candidate hashes sorted before sampling',
                source_locations='first lexicographically ordered verified cross-repository pair',
                note='Reference is not assumed original. Line diffs omit line ending differences and may be empty despite distinct byte hashes. Source is never executed.')
    (out / 'experiment.json').write_text(json.dumps(meta, indent=2), encoding='utf-8')
    print('Selected validation pairs:', len(records))
    for label, count in ALLOCATION.items():
        print(f'{label}: {count} of {len(buckets[label])}')
    print('Rejected source records:', rejected)
    print('Output:', out)

if __name__ == '__main__':
    main()
