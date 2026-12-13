"""Dataset-wide exact SKILL.md identity analysis; read-only main SQLite database.
No dataset source is executed. Temporary tables are disposable working data.
Python 3.10+, standard library only.
"""
import argparse, csv, gzip, hashlib, json, sqlite3, sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

VALID = """typeof(file_sha)='text' AND length(file_sha)=40
AND lower(file_sha) NOT GLOB '*[^0-9a-f]*'
AND typeof(repo_full_name)='text' AND trim(repo_full_name)<>''
AND typeof(path)='text' AND trim(path)<>''"""
STRATUM = "CASE WHEN repositories=1 THEN 'A' WHEN repositories<=10 THEN 'B' WHEN repositories<=100 THEN 'C' ELSE 'D' END"
STATUS = {'mapped_alerts_reported','no_mapped_alerts_reported','incomplete_or_unmapped'}

def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest() if hasattr(hashlib,'file_digest') else hashlib.sha256(f.read()).hexdigest()

def write_query(con, path, sql):
    cur=con.execute(sql)
    opener=gzip.open if path.suffix=='.gz' else open
    with opener(path,'wt',encoding='utf-8',newline='') as f:
        w=csv.writer(f); w.writerow([d[0] for d in cur.description]); w.writerows(cur)

def write_rows(path, rows, fields):
    with path.open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows)

def scalar(con,sql):
    return con.execute(sql).fetchone()[0]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--database',type=Path,required=True)
    p.add_argument('--targets',type=Path,required=True,help='Combined 1500-hash target summary CSV')
    p.add_argument('--output-root',type=Path,default=Path(r'E:\GitSkillsResearch\skill_reuse_analysis'))
    a=p.parse_args(); db=a.database.resolve(strict=True); targets=a.targets.resolve(strict=True)
    stat=db.stat(); target_digest=digest(targets)
    with targets.open(encoding='utf-8-sig',newline='') as f:
        rows=list(csv.DictReader(f))
    if len(rows)!=1500 or len({r['entry_sha'] for r in rows})!=1500 or set(r['status'] for r in rows)-STATUS:
        raise ValueError('Expected the combined 1500 distinct Python targets and known outcome labels')
    out=a.output_root.resolve()/('skill_reuse_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ'))
    out.mkdir(parents=True)
    print('Output:',out,flush=True)
    sql_log=[]
    def execute(con,sql):
        sql_log.append(sql.strip()); return con.execute(sql)
    summary={}
    with sqlite3.connect(db.as_uri()+'?mode=ro',uri=True) as con:
        con.execute('PRAGMA temp_store=FILE')
        con.execute('PRAGMA cache_size=-65536')
        con.execute('BEGIN')
        cols={r[1] for r in con.execute('PRAGMA table_info(artifacts)')}
        required={'repo_full_name','path','filename','file_sha','name','dedup_primary','composition_fetched','composition_truncated','has_scripts','content_fetched','content_sha_ok'}
        if required-cols: raise ValueError('Missing verified schema columns: '+str(required-cols))
        print('Stage 1/4: counting skill records and validating metadata...',flush=True)
        q=f"""SELECT COUNT(*) AS artifact_rows,
          SUM(CASE WHEN filename='SKILL.md' THEN 1 ELSE 0 END) AS exact_skill_filename_rows,
          SUM(CASE WHEN filename='SKILL.md' AND ({VALID}) THEN 1 ELSE 0 END) AS eligible_rows
          FROM artifacts"""
        sql_log.append(q); cur=con.execute(q)
        summary.update(zip([d[0] for d in cur.description],cur.fetchone()))
        summary['excluded_skill_rows']=summary['exact_skill_filename_rows']-summary['eligible_rows']
        print('Stage 2/4: building exact-hash census...',flush=True)
        execute(con,f"""CREATE TEMP TABLE locations AS
        SELECT lower(file_sha) AS sha, repo_full_name AS repository, path,
          COUNT(*) AS row_count,
          MIN(CASE WHEN trim(name)<>'' THEN name END) AS skill_name,
          MAX(CASE WHEN dedup_primary=1 THEN 1 ELSE 0 END) AS primary_record,
          MAX(CASE WHEN content_fetched=1 AND content_sha_ok=1 THEN 1 ELSE 0 END) AS recorded_content_verified,
          MAX(CASE WHEN composition_fetched=1 AND composition_truncated=0 THEN 1 ELSE 0 END) AS complete_composition_flag,
          MAX(CASE WHEN composition_fetched=1 AND composition_truncated=0 AND has_scripts=1 THEN 1 ELSE 0 END) AS scripts_present_flag,
          MAX(CASE WHEN composition_fetched=1 AND composition_truncated=0 AND has_scripts=0 THEN 1 ELSE 0 END) AS scripts_absent_flag
        FROM artifacts WHERE filename='SKILL.md' AND ({VALID})
        GROUP BY lower(file_sha),repo_full_name,path""")
        execute(con,'CREATE INDEX temp.loc_context ON locations(repository,path)')
        execute(con,'CREATE INDEX temp.loc_sha ON locations(sha)')
        execute(con,"""CREATE TEMP TABLE hashes AS SELECT sha,
           COUNT(*) AS locations, SUM(row_count) AS raw_rows, COUNT(DISTINCT repository) AS repositories,
           MIN(skill_name) AS example_skill_name,
           SUM(primary_record) AS primary_locations,
           SUM(recorded_content_verified) AS recorded_verified_content_locations,
           SUM(complete_composition_flag) AS complete_composition_locations,
           COUNT(DISTINCT CASE WHEN complete_composition_flag=1 THEN repository END) AS complete_composition_repositories,
           SUM(scripts_present_flag) AS scripts_present_locations,
           SUM(scripts_absent_flag) AS scripts_absent_locations,
           SUM(CASE WHEN scripts_present_flag=1 AND scripts_absent_flag=1 THEN 1 ELSE 0 END) AS conflicting_script_flag_locations
           FROM locations GROUP BY sha""")
        execute(con,'CREATE UNIQUE INDEX temp.hash_sha ON hashes(sha)')
        for k,q in {
          'distinct_recorded_locations_with_hash':'SELECT COUNT(*) FROM locations',
          'distinct_repository_path_locations':'SELECT COUNT(*) FROM (SELECT repository,path FROM locations GROUP BY repository,path)',
          'conflicting_hash_locations':'SELECT COUNT(*) FROM (SELECT repository,path FROM locations GROUP BY repository,path HAVING COUNT(*)>1)',
          'distinct_skill_hashes':'SELECT COUNT(*) FROM hashes',
          'repositories_with_eligible_skills':'SELECT COUNT(DISTINCT repository) FROM locations',
          'cross_repository_hashes':'SELECT COUNT(*) FROM hashes WHERE repositories>1',
          'multi_location_hashes':'SELECT COUNT(*) FROM hashes WHERE locations>1',
          'same_repository_only_multi_location_hashes':'SELECT COUNT(*) FROM hashes WHERE repositories=1 AND locations>1',
          'locations_of_cross_repository_hashes':'SELECT COALESCE(SUM(locations),0) FROM hashes WHERE repositories>1',
          'repositories_with_cross_repository_hashes':'SELECT COUNT(DISTINCT l.repository) FROM locations l JOIN hashes h ON h.sha=l.sha WHERE h.repositories>1',
          'cross_repository_hashes_with_composition_in_two_or_more_repositories':'SELECT COUNT(*) FROM hashes WHERE repositories>1 AND complete_composition_repositories>=2',
          'hashes_with_exactly_one_primary_location':'SELECT COUNT(*) FROM hashes WHERE primary_locations=1',
        }.items():
            sql_log.append(q); summary[k]=scalar(con,q)
        summary['duplicate_rows_same_hash_location']=summary['eligible_rows']-summary['distinct_recorded_locations_with_hash']
        if summary['distinct_skill_hashes']==0: raise ValueError('No eligible skill hashes')
        summary['cross_repository_hash_percent']=100*summary['cross_repository_hashes']/summary['distinct_skill_hashes']
        print('Stage 3/4: exporting reuse and enrichment summaries...',flush=True)
        exports={
          'skill_reuse_strata.csv':f"""SELECT {STRATUM} AS skill_reuse_group, COUNT(*) AS distinct_hashes,
             SUM(locations) AS hash_location_records, SUM(repositories) AS hash_repository_pairs,
             SUM(CASE WHEN complete_composition_locations>0 THEN 1 ELSE 0 END) AS hashes_with_complete_composition_flag,
             SUM(CASE WHEN complete_composition_repositories>=2 THEN 1 ELSE 0 END) AS hashes_with_complete_composition_in_multiple_repos,
             SUM(CASE WHEN scripts_present_locations>0 THEN 1 ELSE 0 END) AS hashes_with_observed_scripts,
             SUM(CASE WHEN scripts_absent_locations>0 AND scripts_present_locations=0 THEN 1 ELSE 0 END) AS hashes_with_observed_absence_only,
             SUM(CASE WHEN scripts_present_locations=0 AND scripts_absent_locations=0 THEN 1 ELSE 0 END) AS hashes_with_no_known_script_status,
             SUM(CASE WHEN scripts_present_locations>0 AND scripts_absent_locations>0 THEN 1 ELSE 0 END) AS hashes_with_both_script_flags
             FROM hashes GROUP BY skill_reuse_group ORDER BY skill_reuse_group""",
          'repository_count_distribution.csv':"SELECT repositories,COUNT(*) AS distinct_hashes,SUM(locations) AS hash_location_records FROM hashes GROUP BY repositories ORDER BY repositories",
          'top_100_reused_skills.csv':"SELECT * FROM hashes ORDER BY repositories DESC,locations DESC,sha LIMIT 100",
          'skill_hash_census.csv.gz':"SELECT * FROM hashes ORDER BY sha",
        }
        for filename,sql in exports.items():
            sql_log.append(sql); write_query(con,out/filename,sql)
        print('Stage 4/4: linking the 1500 sampled Python files to their recorded skill contexts...',flush=True)
        linkage=[]
        sql='''SELECT l.sha,h.repositories,h.locations,l.skill_name FROM locations l JOIN hashes h ON l.sha=h.sha WHERE l.repository=? AND l.path=? ORDER BY l.sha'''
        sql_log.append(sql)
        for r in rows:
            repo, path=r['source_repository'],r['source_artifact']
            matches=list(con.execute(sql,(repo,path))) if repo and path else []
            rec=dict(r); rec.update(skill_sha='',skill_repositories='',skill_locations='',skill_name='',skill_reuse_group='',link_status='no_source_context' if not repo or not path else 'no_match' if not matches else 'ambiguous' if len(matches)>1 else 'matched')
            if len(matches)==1:
                sha,n,loc,name=matches[0]; rec.update(skill_sha=sha,skill_repositories=n,skill_locations=loc,skill_name=name or '',skill_reuse_group='A' if n==1 else 'B' if n<=10 else 'C' if n<=100 else 'D')
            linkage.append(rec)
        write_rows(out/'python_security_skill_linkage.csv',linkage,list(linkage[0]))
        counts=defaultdict(Counter); unique=defaultdict(set); contexts=defaultdict(set)
        for r in linkage:
            g=r['skill_reuse_group'] or 'unlinked'; counts[g][r['status']]+=1
            if r['skill_sha']: unique[g].add(r['skill_sha']); contexts[g].add((r['source_repository'],r['source_artifact']))
        links=[]
        for g,c in sorted(counts.items()):
            flagged=c['mapped_alerts_reported']; no=c['no_mapped_alerts_reported']; n=flagged+no
            links.append(dict(skill_reuse_group=g,selected_python_hashes=sum(c.values()),flagged=flagged,no_mapped_alerts=no,incomplete=c['incomplete_or_unmapped'],resolved=n,observed_alert_rate=flagged/n if n else '',distinct_linked_skill_hashes=len(unique[g]),distinct_linked_skill_contexts=len(contexts[g])))
        write_rows(out/'python_security_by_skill_reuse.csv',links,list(links[0]))
        summary['security_link_statuses']=dict(Counter(r['link_status'] for r in linkage))
        con.rollback()
    if (db.stat().st_size,db.stat().st_mtime_ns)!=(stat.st_size,stat.st_mtime_ns) or digest(targets)!=target_digest:
        raise RuntimeError('Inputs changed during analysis; do not use outputs')
    (out/'summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    (out/'queries.sql').write_text(';\n\n'.join(sql_log)+';\n',encoding='utf-8')
    meta=dict(database=str(db),database_size=stat.st_size,database_mtime_ns=stat.st_mtime_ns,targets=str(targets),targets_sha256=target_digest,script_sha256=digest(Path(__file__)),python=sys.version,sqlite=sqlite3.sqlite_version,definition='Exact recorded SKILL.md filename, valid 40-character hex hash (case-normalised), nonempty recorded repository and path. Distinct (hash,repository,path) occurrences; repository spelling as recorded.',notes=['Recorded hashes are not independently recomputed from full text.','Cross-repository identity does not prove copying direction, actual use, or folder identity.','Composition and script coverage are recorded metadata flags, not an independent inventory audit. Missing flags are not absence.','Linked security results are descriptive Python-file sample outcomes grouped by designated SKILL.md context, not skill-level prevalence or a probability sample of skills. Original scan coverage remains unaudited.'],output_sha256={x.name:digest(x) for x in sorted(out.iterdir()) if x.is_file()})
    (out/'experiment.json').write_text(json.dumps(meta,indent=2),encoding='utf-8')
    print(json.dumps(summary,indent=2),flush=True)
    print('COMPLETE:',out,flush=True)

if __name__=='__main__': main()
