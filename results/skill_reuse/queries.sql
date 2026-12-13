SELECT COUNT(*) AS artifact_rows,
          SUM(CASE WHEN filename='SKILL.md' THEN 1 ELSE 0 END) AS exact_skill_filename_rows,
          SUM(CASE WHEN filename='SKILL.md' AND (typeof(file_sha)='text' AND length(file_sha)=40
AND lower(file_sha) NOT GLOB '*[^0-9a-f]*'
AND typeof(repo_full_name)='text' AND trim(repo_full_name)<>''
AND typeof(path)='text' AND trim(path)<>'') THEN 1 ELSE 0 END) AS eligible_rows
          FROM artifacts;

CREATE TEMP TABLE locations AS
        SELECT lower(file_sha) AS sha, repo_full_name AS repository, path,
          COUNT(*) AS row_count,
          MIN(CASE WHEN trim(name)<>'' THEN name END) AS skill_name,
          MAX(CASE WHEN dedup_primary=1 THEN 1 ELSE 0 END) AS primary_record,
          MAX(CASE WHEN content_fetched=1 AND content_sha_ok=1 THEN 1 ELSE 0 END) AS recorded_content_verified,
          MAX(CASE WHEN composition_fetched=1 AND composition_truncated=0 THEN 1 ELSE 0 END) AS complete_composition_flag,
          MAX(CASE WHEN composition_fetched=1 AND composition_truncated=0 AND has_scripts=1 THEN 1 ELSE 0 END) AS scripts_present_flag,
          MAX(CASE WHEN composition_fetched=1 AND composition_truncated=0 AND has_scripts=0 THEN 1 ELSE 0 END) AS scripts_absent_flag
        FROM artifacts WHERE filename='SKILL.md' AND (typeof(file_sha)='text' AND length(file_sha)=40
AND lower(file_sha) NOT GLOB '*[^0-9a-f]*'
AND typeof(repo_full_name)='text' AND trim(repo_full_name)<>''
AND typeof(path)='text' AND trim(path)<>'')
        GROUP BY lower(file_sha),repo_full_name,path;

CREATE INDEX temp.loc_context ON locations(repository,path);

CREATE INDEX temp.loc_sha ON locations(sha);

CREATE TEMP TABLE hashes AS SELECT sha,
           COUNT(*) AS locations, SUM(row_count) AS raw_rows, COUNT(DISTINCT repository) AS repositories,
           MIN(skill_name) AS example_skill_name,
           SUM(primary_record) AS primary_locations,
           SUM(recorded_content_verified) AS recorded_verified_content_locations,
           SUM(complete_composition_flag) AS complete_composition_locations,
           COUNT(DISTINCT CASE WHEN complete_composition_flag=1 THEN repository END) AS complete_composition_repositories,
           SUM(scripts_present_flag) AS scripts_present_locations,
           SUM(scripts_absent_flag) AS scripts_absent_locations,
           SUM(CASE WHEN scripts_present_flag=1 AND scripts_absent_flag=1 THEN 1 ELSE 0 END) AS conflicting_script_flag_locations
           FROM locations GROUP BY sha;

CREATE UNIQUE INDEX temp.hash_sha ON hashes(sha);

SELECT COUNT(*) FROM locations;

SELECT COUNT(*) FROM (SELECT repository,path FROM locations GROUP BY repository,path);

SELECT COUNT(*) FROM (SELECT repository,path FROM locations GROUP BY repository,path HAVING COUNT(*)>1);

SELECT COUNT(*) FROM hashes;

SELECT COUNT(DISTINCT repository) FROM locations;

SELECT COUNT(*) FROM hashes WHERE repositories>1;

SELECT COUNT(*) FROM hashes WHERE locations>1;

SELECT COUNT(*) FROM hashes WHERE repositories=1 AND locations>1;

SELECT COALESCE(SUM(locations),0) FROM hashes WHERE repositories>1;

SELECT COUNT(DISTINCT l.repository) FROM locations l JOIN hashes h ON h.sha=l.sha WHERE h.repositories>1;

SELECT COUNT(*) FROM hashes WHERE repositories>1 AND complete_composition_repositories>=2;

SELECT COUNT(*) FROM hashes WHERE primary_locations=1;

SELECT CASE WHEN repositories=1 THEN 'A' WHEN repositories<=10 THEN 'B' WHEN repositories<=100 THEN 'C' ELSE 'D' END AS skill_reuse_group, COUNT(*) AS distinct_hashes,
             SUM(locations) AS hash_location_records, SUM(repositories) AS hash_repository_pairs,
             SUM(CASE WHEN complete_composition_locations>0 THEN 1 ELSE 0 END) AS hashes_with_complete_composition_flag,
             SUM(CASE WHEN complete_composition_repositories>=2 THEN 1 ELSE 0 END) AS hashes_with_complete_composition_in_multiple_repos,
             SUM(CASE WHEN scripts_present_locations>0 THEN 1 ELSE 0 END) AS hashes_with_observed_scripts,
             SUM(CASE WHEN scripts_absent_locations>0 AND scripts_present_locations=0 THEN 1 ELSE 0 END) AS hashes_with_observed_absence_only,
             SUM(CASE WHEN scripts_present_locations=0 AND scripts_absent_locations=0 THEN 1 ELSE 0 END) AS hashes_with_no_known_script_status,
             SUM(CASE WHEN scripts_present_locations>0 AND scripts_absent_locations>0 THEN 1 ELSE 0 END) AS hashes_with_both_script_flags
             FROM hashes GROUP BY skill_reuse_group ORDER BY skill_reuse_group;

SELECT repositories,COUNT(*) AS distinct_hashes,SUM(locations) AS hash_location_records FROM hashes GROUP BY repositories ORDER BY repositories;

SELECT * FROM hashes ORDER BY repositories DESC,locations DESC,sha LIMIT 100;

SELECT * FROM hashes ORDER BY sha;

SELECT l.sha,h.repositories,h.locations,l.skill_name FROM locations l JOIN hashes h ON l.sha=h.sha WHERE l.repository=? AND l.path=? ORDER BY l.sha;
