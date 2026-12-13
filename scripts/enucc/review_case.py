import csv
import sqlite3
import hashlib
import os
import sys
from pathlib import Path

case_id = sys.argv[1].upper()

sample = (
    Path.home()
    / "gitskills/results/manual_validation_82532/sample.csv"
)

database = (
    Path("/mnt/scratch/users")
    / os.environ["USER"]
    / "gitskills/agent_skills_release.db"
)

with sample.open(newline="") as f:
    matches = [
        r for r in csv.DictReader(f)
        if r["case_id"] == case_id
    ]

if len(matches) != 1:
    raise ValueError("Expected exactly one matching case")

case = matches[0]

db = sqlite3.connect(
    f"file:{database}?mode=ro",
    uri=True
)

row = db.execute(
    """
    SELECT repo_full_name, artifact_path,
           entry_name, entry_sha, entry_size, content
    FROM artifact_siblings
    WHERE _rowid_ = ?
    """,
    (int(case["source_rowid"]),)
).fetchone()

db.close()

if row is None:
    raise ValueError("Source record missing")

repo, artifact, name, sha, size, content = row

if (repo, artifact, name, sha) != (
    case["repository"],
    case["artifact_path"],
    case["file"],
    case["entry_sha"]
):
    raise ValueError("Source metadata mismatch")

data = (
    content.encode("utf-8")
    if isinstance(content, str)
    else content
)

actual_sha = hashlib.sha1(
    b"blob " + str(len(data)).encode("ascii")
    + b"\0" + data
).hexdigest()

if actual_sha != sha or len(data) != size:
    raise ValueError("Source integrity check failed")

lines = data.decode("utf-8").splitlines()
target = int(case["line"])

print("SOURCE INTEGRITY VERIFIED")
print("Case:", case_id)
print("Repository:", repo)
print("File:", name)
print("Rule:", case["rule_id"])
print("Severity:", case["security_severity"])
print("Message:", case["message"])
print("Affected line:", target)
print("Total lines:", len(lines))
print()

if len(lines) <= 400:
    start, end = 1, len(lines)
else:
    start = max(1, target - 60)
    end = min(len(lines), target + 60)

for i in range(start, end + 1):
    marker = ">>>" if i == target else "   "
    print(f"{marker} {i:5d} | {lines[i-1]}")
