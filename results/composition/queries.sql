CREATE TEMP TABLE loc AS
SELECT lower(file_sha) AS sha, repo_full_name AS repository, path,
COUNT(*) AS metadata_rows, MIN(sibling_count) AS reported_siblings_min,
MAX(sibling_count) AS reported_siblings_max
FROM artifacts WHERE filename='SKILL.md' AND typeof(file_sha)='text'
AND length(file_sha)=40 AND lower(file_sha) NOT GLOB '*[^0-9a-f]*'
AND typeof(repo_full_name)='text' AND trim(repo_full_name)<>''
AND typeof(path)='text' AND trim(path)<>''
AND composition_fetched=1 AND composition_truncated=0
GROUP BY lower(file_sha),repo_full_name,path;

CREATE TEMP TABLE candidates AS
SELECT sha FROM loc GROUP BY sha HAVING COUNT(DISTINCT repository)>=2;

CREATE TEMP TABLE chosen AS
SELECT l.* FROM loc l JOIN candidates c ON l.sha=c.sha;

CREATE INDEX temp.chosen_context ON chosen(repository,path);

SELECT sha,repository,path,metadata_rows,reported_siblings_min,reported_siblings_max
FROM chosen ORDER BY sha,repository,path;

SELECT c.sha,c.repository,c.path,s.entry_name,s.entry_type,s.entry_sha,s.entry_size
FROM chosen c JOIN artifact_siblings s
ON c.repository=s.repo_full_name AND c.path=s.artifact_path
ORDER BY c.sha,c.repository,c.path,s.entry_name;
