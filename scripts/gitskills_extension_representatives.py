"""Select verified representative Python files for the 375-hash GitSkills experiment."""
import argparse
import csv
import hashlib
import json
import re
import sqlite3
from collections import Counter, defaultdict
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
POPULATION = {"A": 295206, "B": 21000, "C": 2107, "D": 75}
SAMPLE = {"A": 375, "B": 375, "C": 375}
FIELDS = ["rank", "reuse_group", "entry_sha", "occurrences", "repositories",
          "population_size", "group_sample_size", "seed", "example_filename",
          "file_size", "source_repository", "source_artifact", "source_filename",
          "extracted_path", "hash_verified", "status", "rejected_candidates",
          "previous_target", "same_previous_context", "error"]

def sha1_blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()

def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))

def write_csv(path, rows, fields):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

def group_for(n):
    if n < 1:
        raise ValueError("Repository count must be positive")
    return "A" if n == 1 else "B" if n <= 10 else "C" if n <= 100 else "D"

def safe_source_name(name):
    parts = name.split("/")
    for p in parts:
        if (not p or p in (".", "..") or
            re.search(r'[\\<>:"|?*\x00-\x1f]', p) or
            p.endswith((" ", ".")) or
            re.match(r"^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)", p, re.I)):
            raise ValueError("Unsafe or Windows-incompatible relative path")
    return parts[-1]

def validate_sample(rows):
    if Counter(r["reuse_group"] for r in rows) != SAMPLE:
        raise ValueError("Sample group counts do not match the approved design")
    if len({r["entry_sha"] for r in rows}) != sum(SAMPLE.values()):
        raise ValueError("Expected 1125 distinct hashes")
    for r in rows:
        g = r["reuse_group"]
        if not re.fullmatch("[0-9a-f]{40}", r["entry_sha"]):
            raise ValueError("Invalid hash")
        if (int(r["population_size"]) != POPULATION[g] or
            int(r["group_sample_size"]) != SAMPLE[g] or int(r["seed"]) != 45 or
            group_for(int(r["repositories"])) != g or
            int(r["occurrences"]) < int(r["repositories"])):
            raise ValueError(f"Inconsistent sample row: {r}")

def extract(con, rows, run, previous):
    # Retrieve narrow metadata once. Do not sort or cache large source blobs.
    # Ordinary SQLite tables provide rowid; explicitly test this assumption.
    try:
        con.execute("SELECT _rowid_ FROM artifact_siblings LIMIT 1").fetchone()
    except sqlite3.OperationalError as exc:
        raise RuntimeError("artifact_siblings has no accessible SQLite rowid; review schema") from exc
    placeholders = ",".join("?" for _ in rows)
    sql = f"""SELECT _rowid_ AS rid, entry_sha, repo_full_name, artifact_path,
                     entry_name, entry_size
              FROM artifact_siblings
              WHERE {FILTER} AND entry_sha IN ({placeholders})
              ORDER BY entry_sha, repo_full_name, artifact_path, entry_name, _rowid_"""
    candidates = defaultdict(list)
    for rec in con.execute(sql, [r["entry_sha"] for r in rows]):
        candidates[rec["entry_sha"]].append(rec)

    # Reconcile all selected counts before writing any representative source.
    for r in rows:
        records = candidates[r["entry_sha"]]
        repo_count = len({x["repo_full_name"] for x in records if x["repo_full_name"] is not None})
        if len(records) != int(r["occurrences"]) or repo_count != int(r["repositories"]):
            raise ValueError(f"Database count mismatch for {r['entry_sha']}: "
                             f"records={len(records)}, repositories={repo_count}")
    manifest, rejections = [], []
    for rank, r in enumerate(rows, 1):
        sha = r["entry_sha"]
        records = candidates[sha]
        old = previous.get(sha)
        item = dict(r, rank=rank, example_filename=min(x["entry_name"] for x in records),
                    file_size="", source_repository="", source_artifact="", source_filename="",
                    extracted_path="", hash_verified=False, status="no_verified_content",
                    rejected_candidates=0, previous_target=bool(old),
                    same_previous_context="", error="")
        for rec in records:
            try:
                if not rec["repo_full_name"] or not rec["artifact_path"]:
                    raise ValueError("Missing source context")
                basename = safe_source_name(rec["entry_name"])
                content = con.execute("SELECT content FROM artifact_siblings WHERE _rowid_ = ?",
                                      (rec["rid"],)).fetchone()[0]
                data = content.encode("utf-8") if isinstance(content, str) else content
                if not isinstance(data, bytes):
                    raise ValueError("Unexpected content type")
                if len(data) != rec["entry_size"] or sha1_blob(data) != sha:
                    raise ValueError("Git blob SHA-1 or byte size mismatch")
            except (ValueError, UnicodeError) as exc:
                item["rejected_candidates"] += 1
                rejections.append(dict(rank=rank, entry_sha=sha, repository=rec["repo_full_name"],
                                       artifact_path=rec["artifact_path"], entry_name=rec["entry_name"],
                                       error=str(exc)))
                continue
            folder = run / "representative_files" / f"target_{rank:03d}_{sha[:12]}"
            folder.mkdir(parents=True, exist_ok=False)
            destination = folder / basename
            with destination.open("xb") as f:
                f.write(data)
            if sha1_blob(destination.read_bytes()) != sha:
                raise RuntimeError(f"Written file verification failed: {destination}")
            key = (rec["repo_full_name"], rec["artifact_path"], rec["entry_name"])
            item.update(file_size=len(data), source_repository=key[0], source_artifact=key[1],
                        source_filename=key[2], extracted_path=str(destination),
                        hash_verified=True, status="extracted",
                        same_previous_context=(key == old) if old else "")
            break
        if item["status"] != "extracted":
            item["error"] = "No candidate satisfied source identity and path checks; no substitution"
        manifest.append(item)
        # Keep partial manifest in this new run folder if interrupted.
        write_csv(run / "representative_files_manifest.csv", manifest, FIELDS)
        print(f"Target {rank:03d}/{len(rows)} | {r['reuse_group']} | {item['status']} | "
              f"{item['source_filename'] or item['example_filename']}", flush=True)
    write_csv(run / "rejected_candidates.csv", rejections,
              ["rank", "entry_sha", "repository", "artifact_path", "entry_name", "error"])
    return manifest

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--workspace", type=Path, default=Path(r"E:\GitSkillsResearch"))
    p.add_argument("--database", type=Path, default=Path(r"E:\agent_skills_release.db"))
    p.add_argument("--sample", type=Path, required=True)
    a = p.parse_args()
    root = a.workspace.resolve() / "reuse_analysis"
    sample_path = a.sample.resolve(strict=True)
    rows = read_csv(sample_path)
    validate_sample(rows)
    db = a.database.resolve(strict=True)
    audit_path = sample_path.parent / 'experiment.json'
    audit = json.loads(audit_path.read_text(encoding='utf-8-sig'))
    if (hashlib.sha256(sample_path.read_bytes()).hexdigest() != audit['extension_sample_sha256']
        or audit['population'] != POPULATION or audit['additional_counts'] != {**SAMPLE, 'D': 0}
        or audit['extension_seed'] != 45 or audit['overlap'] != 0
        or audit['original_membership_reproduced'] is not True
        or (db.stat().st_size, db.stat().st_mtime_ns) != (audit['database_size'], audit['database_mtime_ns'])):
        raise ValueError('Sample audit or dataset identity mismatch')
    previous_path = root / "representative_files_manifest.csv"
    previous = {}
    if previous_path.is_file():
        for r in read_csv(previous_path):
            previous[r["entry_sha"]] = (r["source_repository"], r["source_artifact"], r["source_filename"])
    run = root / ("extension_representatives_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ"))
    run.mkdir(parents=True, exist_ok=False)
    meta = dict(sample=str(sample_path), sample_sha256=hashlib.sha256(sample_path.read_bytes()).hexdigest(),
                sample_audit_sha256=hashlib.sha256(audit_path.read_bytes()).hexdigest(),
                database=str(db), database_size=db.stat().st_size, database_mtime_ns=db.stat().st_mtime_ns,
                filter=FILTER, seed=45, population=POPULATION, sample_sizes=SAMPLE,
                selection="first hash- and size-verified candidate with safe relative path, "
                          "ordered by repository, skill path, filename, rowid",
                previous_manifest=str(previous_path) if previous else None,
                status="started")
    def save_meta():
        (run / "experiment.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    save_meta()
    print("Output:", run, flush=True)
    try:
        with sqlite3.connect(db.as_uri() + "?mode=ro", uri=True) as con:
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA query_only=ON")
            con.execute("BEGIN")
            manifest = extract(con, rows, run, previous)
        verified = [r for r in manifest if r["status"] == "extracted"]
        groups = {(r["source_repository"], r["source_artifact"]) for r in verified}
        same = sum(r["same_previous_context"] is True for r in verified)
        overlap = sum(r["previous_target"] for r in manifest)
        meta.update(status="completed" if len(verified) == len(rows) else "review_required",
                    selected=len(rows), verified=len(verified), distinct_source_contexts=len(groups),
                    previous_target_overlap=overlap, same_previous_context=same)
        save_meta()
        print("\nSelected hashes:", len(rows))
        for g in SAMPLE:
            print(f"Group {g}: {sum(r['reuse_group']==g for r in verified)}/{SAMPLE[g]} verified")
        print("Verified representatives:", len(verified))
        print("Failed representatives:", len(rows)-len(verified))
        print("Distinct source skill locations:", len(groups))
        print("Previous target overlap:", overlap)
        print("Same previous source context:", same)
        print("Output:", run)
        if len(verified) != len(rows):
            raise SystemExit("Review unverified representatives before proceeding; no substitutions.")
    except Exception as exc:
        meta.update(status="failed", error=str(exc))
        save_meta()
        raise

if __name__ == "__main__":
    main()
