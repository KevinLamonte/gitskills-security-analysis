import csv
import sqlite3
import json
import hashlib
import os
from pathlib import Path
from collections import Counter, defaultdict

root = (
    Path("/mnt/scratch/users")
    / os.environ["USER"]
    / "gitskills/codeql_census"
)

allowed = {
    "flagged",
    "no_mapped_alert",
    "unresolved",
    "flagged_context_unresolved"
}

configs = defaultdict(list)
errors = []
pilot = root.parent / "codeql_pilot_v2/summary.json"

if not pilot.is_file():
    raise FileNotFoundError(pilot)

summaries = [pilot] + sorted(root.glob("batch_*/summary.json"))

plan = sqlite3.connect(
    f"file:{root.parent / 'codeql_plan.sqlite'}?mode=ro",
    uri=True
)

for p in summaries:
    try:
        s = json.loads(p.read_text())
        e = json.loads(
            (p.parent / "experiment.json").read_text()
        )
        f = p.parent / "target_summary.csv"

        checksum = hashlib.sha256(f.read_bytes()).hexdigest()

        if checksum != s["target_summary_sha256"]:
            raise ValueError("Checksum mismatch")

        with f.open(newline="") as handle:
            rows = list(csv.DictReader(handle))

        counts = Counter(r["status"] for r in rows)

        if len(rows) != s["targets"]:
            raise ValueError("Target count mismatch")

        if counts != Counter(s["target_status"]):
            raise ValueError("Status count mismatch")

        if set(counts) - allowed:
            raise ValueError("Unknown status")

        if any(not r["entry_sha"].strip() for r in rows):
            raise ValueError("Missing target hash")

        for r in rows:
            alerts = int(r["alerts"])
            positive = r["status"] in {
                "flagged", "flagged_context_unresolved"
            }
            if alerts < 0 or (alerts > 0) != positive:
                raise ValueError("Alert/status inconsistency")

        start, end = s["context_range"]

        if end - start + 1 != s["contexts"]:
            raise ValueError("Context range mismatch")

        if start != e["start"] or s["contexts"] != e["count"]:
            raise ValueError("Experiment range mismatch")

        if sum(s["context_status"].values()) != s["contexts"]:
            raise ValueError("Context count mismatch")

        fields = (
            "entry_sha", "reuse_group", "repositories",
            "source_rowid", "entry_name"
        )

        expected = {
            tuple("" if v is None else str(v) for v in record)
            for record in plan.execute(
                """SELECT entry_sha, reuse_group, repositories,
                          source_rowid, entry_name
                   FROM targets
                   WHERE group_id BETWEEN ? AND ?""",
                (start, end)
            )
        }

        actual = {
            tuple(r[k] for k in fields)
            for r in rows
        }

        if expected != actual or len(actual) != len(rows):
            raise ValueError(
                f"Plan mismatch: missing={len(expected-actual)}, "
                f"unexpected={len(actual-expected)}, "
                f"duplicates={len(rows)-len(actual)}"
            )

        config = json.dumps({
            k: v for k, v in e.items()
            if k not in {"start", "count"}
        }, sort_keys=True)

        configs[config].append((s, rows))

    except Exception as exc:
        errors.append((p.parent.name, str(exc)))


def report(counts):
    flagged = counts["flagged"]
    negative = counts["no_mapped_alert"]
    partial = counts["flagged_context_unresolved"]
    unresolved = counts["unresolved"]

    resolved = flagged + negative
    total = sum(counts.values())

    print("Total targets:", total)
    print("Resolved targets:", resolved)
    print("Unresolved context targets:", unresolved + partial)
    print("Flagged:", flagged)
    print("Flagged in unresolved contexts:", partial)
    print("All alert-positive targets:", flagged + partial)

    if resolved:
        print("Resolved alert-positive rate:",
              round(100 * flagged / resolved, 4), "%")

    if total:
        print("Observed alert-positive proportion:",
              round(100 * (flagged + partial) / total, 4), "%")


print("Summary files:", len(summaries))
print("Validated batches:", sum(map(len, configs.values())))
print("Excluded batches:", len(errors))
print("Distinct configurations:", len(configs))

global_hashes = Counter()

for i, (config, batches) in enumerate(configs.items(), 1):

    totals = Counter()
    contexts = Counter()
    hashes = Counter()
    groups = defaultdict(Counter)
    ranges = []

    for s, rows in batches:
        contexts.update(s["context_status"])
        ranges.append(tuple(s["context_range"]))

        for r in rows:
            totals[r["status"]] += 1
            hashes[r["entry_sha"]] += 1
            groups[r["reuse_group"]][r["status"]] += 1

    global_hashes.update(hashes)

    duplicates = sum(n - 1 for n in hashes.values())

    ranges.sort()
    overlaps = []
    gaps = []

    last_end = ranges[0][0] - 1

    for start, end in ranges:
        if start <= last_end:
            overlaps.append((start, min(end, last_end)))
        elif start > last_end + 1:
            gaps.append((last_end + 1, start - 1))

        last_end = max(last_end, end)

    print("\nCONFIGURATION", i)
    print("Metadata:", config)
    print("Batches:", len(batches))
    print("Context outcomes:", dict(contexts))
    print("Context range:", ranges[0][0], last_end)
    print("Context gaps:", gaps)
    print("Context overlaps:", overlaps)
    print("Unique hashes:", len(hashes))
    print("Duplicate records:", duplicates)
    print("Target outcomes:", dict(totals))

    if duplicates or overlaps:
        print("Rates withheld: duplicates or overlaps")
        continue

    print("\nOVERALL RESULTS")
    report(totals)

    print("\nRESULTS BY REUSE GROUP")

    for group, counts in sorted(groups.items()):
        print("\nReuse group:", group)
        print("Outcomes:", dict(counts))
        report(counts)

print("\nGLOBAL DUPLICATE RECORDS:",
      sum(n - 1 for n in global_hashes.values()))

print("\nVALIDATION ERRORS:")

for error in errors:
    print(*error)


plan.close()
