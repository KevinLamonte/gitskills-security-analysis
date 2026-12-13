"""Compare recorded bundled-file inventories for identical SKILL.md hashes.
Read-only SQLite source; temporary tables are connection-local. No code execution.
Python 3.10+; standard library only.
"""
import argparse, csv, hashlib, json, re, sqlite3, sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ELIGIBLE = """filename='SKILL.md' AND typeof(file_sha)='text'
AND length(file_sha)=40 AND lower(file_sha) NOT GLOB '*[^0-9a-f]*'
AND typeof(repo_full_name)='text' AND trim(repo_full_name)<>''
AND typeof(path)='text' AND trim(path)<>''"""
SQL = [
f"""CREATE TEMP TABLE loc AS
SELECT lower(file_sha) AS sha, repo_full_name AS repository, path,
COUNT(*) AS metadata_rows, MIN(sibling_count) AS reported_siblings_min,
MAX(sibling_count) AS reported_siblings_max
FROM artifacts WHERE {ELIGIBLE}
AND composition_fetched=1 AND composition_truncated=0
GROUP BY lower(file_sha),repo_full_name,path""",
"""CREATE TEMP TABLE candidates AS
SELECT sha FROM loc GROUP BY sha HAVING COUNT(DISTINCT repository)>=2""",
"""CREATE TEMP TABLE chosen AS
SELECT l.* FROM loc l JOIN candidates c ON l.sha=c.sha""",
"""CREATE INDEX temp.chosen_context ON chosen(repository,path)""",
"""SELECT sha,repository,path,metadata_rows,reported_siblings_min,reported_siblings_max
FROM chosen ORDER BY sha,repository,path""",
"""SELECT c.sha,c.repository,c.path,s.entry_name,s.entry_type,s.entry_sha,s.entry_size
FROM chosen c JOIN artifact_siblings s
ON c.repository=s.repo_full_name AND c.path=s.artifact_path
ORDER BY c.sha,c.repository,c.path,s.entry_name"""
]
HEX = re.compile(r'[0-9a-fA-F]{40}\Z')

def write_csv(path,rows,fields):
    with path.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields)
        w.writeheader(); w.writerows(rows)

def digest(obj):
    return hashlib.sha256(json.dumps(obj,ensure_ascii=True,separators=(',',':')).encode()).hexdigest()

def pairs(n): return n*(n-1)//2

def cross_pairs(rows):
    return pairs(len(rows))-sum(pairs(n) for n in Counter(r['repository'] for r in rows).values())

def same_pairs(rows,field):
    groups=defaultdict(list)
    for r in rows: groups[r[field]].append(r)
    return sum(cross_pairs(g) for g in groups.values())

def analyse(db,out,expected):
    con=sqlite3.connect(db.as_uri()+'?mode=ro',uri=True)
    con.row_factory=sqlite3.Row
    try:
        con.execute('BEGIN')
        print('Building composition-eligible skill locations...',flush=True)
        for q in SQL[:4]: con.execute(q)
        count=con.execute('SELECT COUNT(*) FROM candidates').fetchone()[0]
        print('Eligible skill hashes:',count,flush=True)
        if expected is not None and count!=expected:
            raise ValueError(f'Expected {expected} hashes from reuse census; got {count}')
        locations=[dict(r) for r in con.execute(SQL[4])]
        print('Composition-flagged locations:',len(locations),flush=True)
        inventories=defaultdict(list)
        print('Reading recorded sibling metadata (no source content)...',flush=True)
        for r in con.execute(SQL[5]):
            inventories[(r['sha'],r['repository'],r['path'])].append((r['entry_name'],r['entry_type'],r['entry_sha'],r['entry_size']))
    finally:
        con.close()
    contexts=[]; records=[]; groups=defaultdict(list); types=Counter()
    for row in locations:
        key=tuple(row[k] for k in ('sha','repository','path'))
        entries=inventories[key]
        files={}; reasons=set(); nonfiles=0
        if row['metadata_rows']!=1: reasons.add('ambiguous_composition_metadata')
        if not entries and (row['reported_siblings_min']!=0 or row['reported_siblings_max']!=0):
            reasons.add('no_sibling_rows_without_explicit_zero_count')
        for name,kind,sha,size in entries:
            types[str(kind)]+=1
            records.append(dict(sha=row['sha'],repository=row['repository'],path=row['path'],
                entry_name=name,entry_type=kind,entry_sha=sha,entry_size=size))
            if kind!='file':
                nonfiles+=1
                if kind is None: reasons.add('missing_entry_type')
                continue
            if not isinstance(name,str) or not name.strip():
                reasons.add('missing_file_path'); continue
            # Exact stored relative names, with no case or slash normalisation.
            if name in files: reasons.add('duplicate_file_path')
            if not isinstance(sha,str) or not HEX.fullmatch(sha):
                reasons.add('missing_or_invalid_file_hash')
            files[name]=sha.lower() if isinstance(sha,str) else None
        py={n:h for n,h in files.items() if n.lower().endswith('.py')}
        row.update(recorded_sibling_rows=len(entries), recorded_nonfile_rows=nonfiles,
            distinct_recorded_file_paths=len(files), distinct_recorded_python_paths=len(py),
            status='excluded' if reasons else 'comparable', reason=';'.join(sorted(reasons)),
            file_path_signature=digest(sorted(files)) if not reasons else '',
            file_inventory_signature=digest(sorted(files.items())) if not reasons else '',
            python_path_signature=digest(sorted(py)) if not reasons else '',
            python_inventory_signature=digest(sorted(py.items())) if not reasons else '')
        contexts.append(row); groups[row['sha']].append(row)
    results=[]
    for sha,rows in sorted(groups.items()):
        usable=[r for r in rows if r['status']=='comparable']
        total=cross_pairs(usable)
        fs=same_pairs(usable,'file_inventory_signature')
        fp=same_pairs(usable,'file_path_signature')
        ps=same_pairs(usable,'python_inventory_signature')
        pp=same_pairs(usable,'python_path_signature')
        # For Python, also describe comparisons where either side has recorded Python.
        empty=[r for r in usable if r['distinct_recorded_python_paths']==0]
        pe=cross_pairs(empty)
        assert 0<=fs<=fp<=total and 0<=ps<=pp<=total and pe<=ps
        results.append(dict(sha=sha,composition_flagged_locations=len(rows),
            composition_flagged_repositories=len({r['repository'] for r in rows}),
            comparable_locations=len(usable),comparable_repositories=len({r['repository'] for r in usable}),
            excluded_locations=len(rows)-len(usable),cross_repository_context_pairs=total,
            identical_file_inventory_pairs=fs,different_file_inventory_pairs=total-fs,
            same_file_paths_different_hashes_pairs=fp-fs,different_file_paths_pairs=total-fp,
            pairs_with_python_on_either_side=total-pe,
            identical_python_inventory_pairs_with_python=ps-pe,
            different_python_inventory_pairs=total-ps,
            same_python_paths_different_hashes_pairs=pp-ps,different_python_paths_pairs=total-pp,
            status='comparable' if total else 'no_comparable_cross_repo_pair'))
    assert len(results)==count
    assert sum(r['composition_flagged_locations'] for r in results)==len(contexts)
    for name,rows in [('context_inventories.csv',contexts),('recorded_siblings.csv',records),('skill_composition_comparison.csv',results)]:
        if rows: write_csv(out/name,rows,list(rows[0]))
        elif name=='recorded_siblings.csv': write_csv(out/name,[],['sha','repository','path','entry_name','entry_type','entry_sha','entry_size'])
    summary=dict(eligible_skill_hashes=count, composition_flagged_locations=len(contexts),
        excluded_locations=sum(r['status']=='excluded' for r in contexts),
        comparable_skill_hashes=sum(r['cross_repository_context_pairs']>0 for r in results),
        hashes_with_any_different_file_inventory=sum(r['different_file_inventory_pairs']>0 for r in results),
        hashes_with_all_comparable_file_inventories_identical=sum(r['cross_repository_context_pairs']>0 and r['different_file_inventory_pairs']==0 for r in results),
        hashes_with_any_python_on_either_side=sum(r['pairs_with_python_on_either_side']>0 for r in results),
        hashes_with_any_different_python_inventory=sum(r['different_python_inventory_pairs']>0 for r in results),
        hashes_with_all_comparable_python_inventories_identical_and_python_present=sum(r['pairs_with_python_on_either_side']>0 and r['different_python_inventory_pairs']==0 for r in results),
        recorded_entry_types=dict(types),
        pair_counts={k:sum(r[k] for r in results) for k in ('cross_repository_context_pairs','identical_file_inventory_pairs','different_file_inventory_pairs','same_file_paths_different_hashes_pairs','different_file_paths_pairs','pairs_with_python_on_either_side','identical_python_inventory_pairs_with_python','different_python_inventory_pairs','same_python_paths_different_hashes_pairs','different_python_paths_pairs')})
    (out/'summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    (out/'queries.sql').write_text(';\n\n'.join(SQL)+';\n',encoding='utf-8')
    meta=dict(database=str(db),database_size=db.stat().st_size,database_mtime_ns=db.stat().st_mtime_ns,
        python=sys.version,sqlite=sqlite3.sqlite_version,expected_hashes=expected,
        script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        definition='Exact SKILL.md recorded hash, complete composition flags in >=2 repositories; compare exact recorded file path and recorded hash sets, separately for .py files; only cross-repository location pairs.',
        limitations=['Metadata flags are not independently verified complete inventories; file content hashes are not recomputed.',
        'Non-file entries are recorded but excluded from file comparisons. Reported sibling counts are retained for audit, not assumed equivalent to file counts.',
        'Ambiguous or unverifiable file inventories excluded; zero comparable pairs not classified as identical.',
        'Pair counts are not independent; report hash-level results separately. No claim about direction, actual usage, or security from hash differences alone.',
        'Only composition-enriched subset; not a representative sample of all reused skills.'],
        output_sha256={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir() if p.is_file()})
    (out/'experiment.json').write_text(json.dumps(meta,indent=2),encoding='utf-8')
    print(json.dumps(summary,indent=2),flush=True)
    print('COMPLETE:',out,flush=True)
    return summary

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--database',type=Path,required=True)
    p.add_argument('--output-root',type=Path,default=Path(r'E:\GitSkillsResearch\skill_reuse_analysis'))
    p.add_argument('--expected-hashes',type=int,default=1008)
    a=p.parse_args()
    db=a.database.resolve(strict=True)
    out=a.output_root.resolve()/('composition_comparison_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ'))
    out.mkdir(parents=True,exist_ok=False)
    analyse(db,out,a.expected_hashes)

if __name__=='__main__': main()
