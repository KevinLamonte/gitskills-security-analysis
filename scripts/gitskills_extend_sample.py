"""Reconstruct and validate the original GitSkills sampling frame; select new hashes.
Read-only SQLite access. Does not extract or execute dataset source files.
"""
import argparse
import csv
import hashlib
import json
import random
import re
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

FILTER = """entry_type = 'file'
AND LOWER(entry_name) LIKE '%.py'
AND entry_sha IS NOT NULL AND TRIM(entry_sha) != ''
AND content_fetched = 1
AND content IS NOT NULL AND LENGTH(content) > 0
AND entry_size > 0
AND INSTR(entry_name, '__MACOSX') = 0
AND entry_name NOT GLOB '._*'
AND entry_name NOT GLOB '*/._*'
AND INSTR(content, CHAR(0)) = 0"""
POPULATION = {'A': 295206, 'B': 21000, 'C': 2107, 'D': 75}
ORIGINAL = {'A': 100, 'B': 100, 'C': 100, 'D': 75}
ADDITIONAL = {'A': 375, 'B': 375, 'C': 375, 'D': 0}
SEED_OLD, SEED_NEW = 44, 45
FIELDS = ['reuse_group', 'entry_sha', 'occurrences', 'repositories',
          'population_size', 'group_sample_size', 'seed']
SQL = f'''SELECT entry_sha, COUNT(*) AS occurrences,
                  COUNT(DISTINCT repo_full_name) AS repositories
           FROM artifact_siblings WHERE {FILTER}
           GROUP BY entry_sha ORDER BY entry_sha'''


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def stratum(n):
    require(n >= 1, 'Hash has no counted repositories')
    return 'A' if n == 1 else 'B' if n <= 10 else 'C' if n <= 100 else 'D'


def select_extension(db, old, context_meta, out_root):
    meta = json.loads(context_meta.read_text(encoding='utf-8-sig'))
    require(digest(old) == meta['sample_sha256'], 'Original sample checksum mismatch')
    with old.open(encoding='utf-8-sig', newline='') as f:
        rows = list(csv.DictReader(f))
    require(Counter(r['reuse_group'] for r in rows) == ORIGINAL, 'Original stratum counts differ')
    old_by_hash = {r['entry_sha']: r for r in rows}
    require(len(old_by_hash) == len(rows), 'Duplicate original hash')
    for r in rows:
        g = r['reuse_group']
        require(int(r['population_size']) == POPULATION[g] and int(r['group_sample_size']) == ORIGINAL[g]
                and int(r['seed']) == SEED_OLD and stratum(int(r['repositories'])) == g,
                'Original sample metadata mismatch')
    stat = db.stat()
    if 'database_size' in meta:
        require(stat.st_size == int(meta['database_size']), 'Dataset size differs from original metadata')
    frame = {g: [] for g in POPULATION}
    print('Rebuilding eligible hash population from read-only SQLite...', flush=True)
    with sqlite3.connect(db.as_uri() + '?mode=ro', uri=True) as con:
        con.execute('PRAGMA query_only=ON')
        con.execute('BEGIN')
        for sha, occurrences, repos in con.execute(SQL):
            g = stratum(repos)
            require(re.fullmatch('[0-9a-f]{40}', sha) is not None, 'Unexpected hash format: ' + str(sha))
            frame[g].append((sha, occurrences, repos))
    actual = {g: len(v) for g,v in frame.items()}
    print('Population counts:', actual, flush=True)
    require(actual == POPULATION, 'Population mismatch; stop and investigate before sampling')
    require((db.stat().st_size, db.stat().st_mtime_ns) == (stat.st_size, stat.st_mtime_ns), 'Dataset changed during query')
    lookup = {sha: (g, occ, repos) for g, records in frame.items() for sha, occ, repos in records}
    for sha, r in old_by_hash.items():
        require(lookup.get(sha) == (r['reuse_group'], int(r['occurrences']), int(r['repositories'])),
                'Original sample count mismatch: ' + sha)
    rng = random.Random(SEED_OLD)
    for g, records in frame.items():
        reconstructed = records if ORIGINAL[g] == len(records) else rng.sample(records, ORIGINAL[g])
        require({r[0] for r in reconstructed} == {r['entry_sha'] for r in rows if r['reuse_group'] == g},
                'Original seed-44 membership could not be reconstructed in stratum ' + g + '; inspect original sampling code')
    print('Original sample membership and counts verified.', flush=True)
    rng = random.Random(SEED_NEW)
    extension = []
    for g, records in frame.items():
        remaining = [r for r in records if r[0] not in old_by_hash]
        chosen = rng.sample(remaining, ADDITIONAL[g]) if ADDITIONAL[g] else []
        for sha, occ, repos in chosen:
            extension.append(dict(reuse_group=g, entry_sha=sha, occurrences=occ, repositories=repos,
                                  population_size=POPULATION[g], group_sample_size=ADDITIONAL[g], seed=SEED_NEW))
    require(len({r['entry_sha'] for r in extension}) == sum(ADDITIONAL.values()), 'Duplicate extension hash')
    require(not (set(old_by_hash) & {r['entry_sha'] for r in extension}), 'Overlap with original sample')
    out = out_root / ('extension_sample_' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ'))
    out.mkdir(parents=True, exist_ok=False)
    path = out / 'extension_sample.csv'
    with path.open('x', encoding='utf-8-sig', newline='') as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(extension)
    audit = dict(database=str(db), database_size=stat.st_size, database_mtime_ns=stat.st_mtime_ns,
                 original_sample=str(old), original_sample_sha256=digest(old), original_context_metadata_sha256=digest(context_meta),
                 script_sha256=digest(Path(__file__)), extension_sample_sha256=digest(path), sql=SQL,
                 population=actual, original_counts=ORIGINAL, additional_counts=ADDITIONAL,
                 combined_counts={g: ORIGINAL[g]+ADDITIONAL[g] for g in POPULATION},
                 original_seed=SEED_OLD, extension_seed=SEED_NEW, original_membership_reproduced=True,
                 overlap=0, selection='random.Random.sample without replacement from each ordered residual stratum',
                 python_version=__import__('sys').version, sqlite_version=sqlite3.sqlite_version)
    (out/'experiment.json').write_text(json.dumps(audit, indent=2), encoding='utf-8')
    print('Additional selected:', len(extension), '| overlap: 0', flush=True)
    print('Output:', out, flush=True)
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--database', required=True, type=Path)
    p.add_argument('--original-sample', required=True, type=Path)
    p.add_argument('--context-meta', required=True, type=Path)
    p.add_argument('--output-root', required=True, type=Path)
    a = p.parse_args()
    select_extension(a.database.resolve(strict=True), a.original_sample.resolve(strict=True),
                     a.context_meta.resolve(strict=True), a.output_root.resolve())


if __name__ == '__main__':
    main()
