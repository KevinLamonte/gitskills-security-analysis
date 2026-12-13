# Reproduction guide

Run from the repository root in a Linux shell, preferably the original ENUCC environment. See DEPENDENCIES.md and METHODOLOGY.md. These commands are reconstructed from the archived CLI definitions and logs; they have not been executed as a complete pipeline. Use new output directories and retain original evidence. Do not execute extracted third-party source. Keep this repository private.

## 1. Inputs and setup

Obtain the original SQLite dataset from https://zenodo.org/records/21875637. Its recorded uncompressed size is 44,388,249,600 bytes. Compare the file against the recorded digests in DATASET_INTEGRITY.md before proceeding. Size alone does not establish identity. Set paths to your own environment:

```bash
REPO="$PWD"
ROOT=/path/to/new/gitskills
DB="$ROOT/agent_skills_release.db"
CLI=/path/to/codeql/codeql
mkdir -p "$ROOT/scratch"
python --version
"$CLI" version
sha256sum "$DB"
```

Use the separate Bandit and statistical environments described in DEPENDENCIES.md. On ENUCC, schedule expensive work through SLURM rather than running on the login node. The recovered shell scripts contain original cluster settings; inspect them before submission. The full census array submission script is not confirmed in the archive.

## 2. Python eligibility and Bandit census

```bash
python "$REPO/scripts/gitskills_python_census.py" prepare \
  --database "$DB" --output "$ROOT/python_population.sqlite"
python "$REPO/scripts/gitskills_python_census.py" scan \
  --stage "$ROOT/python_population.sqlite" --output "$ROOT/bandit" \
  --workers 4 --batch-size 250 --scratch "$ROOT/scratch"
```

The stage's adjacent JSON must remain with it. Compare against results/census_and_reuse/python_census.json and results/bandit/summary.json. Expected: 444,407 eligible occurrences, 318,388 distinct hashes, 317,385 verified hashes, 1,003 unavailable. Bandit: 315,326 resolved, 118,317 flagged, 197,009 without alerts, 2,059 scan errors. Compare outcome counts, not timestamps or binary SQLite hashes of newly generated stages.

## 3. CodeQL census

The original ENUCC preparation used codeql_population.sqlite (SHA-256 101e3d92071ffb6734e9a97657283b4a09c818b241f0502380b659c406d14bb9, from codeql_prepare_204487.log). The final plan is codeql_plan.sqlite (SHA-256 1371dd4e9170b2cd1c2b7576866e151c027757cd94962a04d626613d2d1be7d3). Preserve both with their adjacent JSON files. They are not included in the GitHub bundle. A fresh plan can be prepared with:

```bash
python "$REPO/scripts/enucc/gitskills_python_census.py" prepare \
  --database "$DB" --output "$ROOT/codeql_population.sqlite"
python "$REPO/scripts/enucc/gitskills_codeql_census_v2.py" plan \
  --database "$DB" --stage "$ROOT/codeql_population.sqlite" \
  --output "$ROOT/codeql_plan.sqlite"
```

The planner verifies the stage checksum and database size/mtime. The final pipeline additionally pins the exact original plan checksum and extractor script checksum. A fresh plan may differ because of metadata and environment. Do not bypass these checks or claim a bitwise reproduction. Recover the original plan if exact replay is required.

First test CodeQL on the script's synthetic smoke fixture:

```bash
python "$REPO/scripts/enucc/gitskills_codeql_census_v2.py" smoke \
  --output "$ROOT/smoke" --scratch "$ROOT/scratch" --codeql "$CLI" --threads 2
```

The following is a reconstructed scan layout, not the recovered SLURM submission command. Run each batch as a scheduled job with four workers and two threads each. The first range is 1–32; subsequent ranges start at 33 and advance by 500 through 103485. The last batch has 453 contexts. The archived logs establish the later range starting at 18033 and the final aggregation establishes contiguous coverage. Do not run overlapping ranges or share output directories between jobs.

```bash
python "$REPO/scripts/enucc/gitskills_codeql_census_v2.py" scan \
  --plan "$ROOT/codeql_plan.sqlite" --output "$ROOT/codeql_pilot_v2" \
  --scratch "$ROOT/scratch" --codeql "$CLI" --start 1 --count 32 --workers 4 --threads 2
# Example next batch; repeat with the appropriate start/count and unique output.
python "$REPO/scripts/enucc/gitskills_codeql_census_v2.py" scan \
  --plan "$ROOT/codeql_plan.sqlite" --output "$ROOT/codeql_census/batch_33" \
  --scratch "$ROOT/scratch" --codeql "$CLI" --start 33 --count 500 --workers 4 --threads 2
```

Retain group ZIPs, summaries and target manifests, not just the CSV totals. aggregate_census_full.py has a fixed root of /mnt/scratch/users/$USER/gitskills/codeql_census; only run it when that is the intended root. Compare its output with results/final_census_aggregation.txt: 208 batches, 103485 contexts, 317385 targets, 310277 resolved, 8742 resolved positives, 76 additional positives in unresolved contexts, 7108 unresolved targets. No context gaps or overlaps. Alert-positive is not confirmed vulnerable.

## 4. Final statistics, CWE and clone search

Requires the original plan, population database and complete scan evidence, plus the matching extractor. Use the statistical environment.

```bash
python "$REPO/scripts/enucc/final_gitskills_analysis.py" \
  --root "$ROOT" --output "$ROOT/final_analysis_replay" \
  --seeds-per-outcome 500 --candidates-per-seed 25
```

Compare pipeline_audit.json, models, cwe and clones outputs against results/final_analysis/. Check 310202 model observations (A–C) and 556 clone pairs above the primary threshold, including 18 discordant pairs. The original plan and extractor digest checks must pass. The full raw group ZIPs are external to the repository; copying the archived CSVs into the expected paths is not a substitute.

## 5. Exact skill reuse and composition

The two archived target summary CSVs contain 375 and 1125 rows with identical headers. Combine them without duplicating the header; the skill reuse script checks 1500 distinct hashes.

```bash
python - <<'PY'
import csv
from pathlib import Path
paths = [Path('results/codeql_original/target_summary.csv'), Path('results/codeql_extension/target_summary.csv')]
with open('combined_targets_replay.csv', 'x', newline='', encoding='utf-8') as out:
    writer = None
    for path in paths:
        with path.open(newline='', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            if writer is None:
                writer = csv.DictWriter(out, fieldnames=reader.fieldnames)
                writer.writeheader()
            assert reader.fieldnames == writer.fieldnames
            writer.writerows(reader)
PY
python "$REPO/scripts/gitskills_skill_reuse.py" --database "$DB" \
  --targets combined_targets_replay.csv --output-root "$ROOT/skill_reuse"
python "$REPO/scripts/gitskills_composition_comparison.py" --database "$DB" \
  --output-root "$ROOT/skill_reuse" --expected-hashes 1008
# Substitute the newly created timestamped composition directory below.
python "$REPO/scripts/gitskills_composition_security.py" --database "$DB" \
  --composition /path/to/composition_comparison_directory --codeql "$CLI" --threads 2
```

Compare results/skill_reuse/, results/composition/ and results/composition_security/. Expected 1,844,777 distinct skill hashes, 302,450 reused across repositories, 1,008 composition pairs, 126 differing inventories and 11 differing Python inventories.

## 6. Validation and deterministic triage

```bash
python "$REPO/scripts/enucc/final_file_validation.py" --root "$ROOT" \
  --final "$ROOT/final_analysis_replay" --output "$ROOT/validation_replay"
python "$REPO/scripts/enucc/full_flagged_review.py" --root "$ROOT" \
  --final "$ROOT/final_analysis_replay" --output "$ROOT/full_review_replay"
python "$REPO/scripts/enucc/deterministic_flagged_review.py" \
  --evidence "$ROOT/full_review_replay" --output "$ROOT/deterministic_replay"
```

The full evidence directory must contain its source shards; the GitHub manifest alone is insufficient. Compare validation/full_flagged_review and validation/deterministic_review. Expected 8818 files and 17626 alerts, with 613 risk patterns, 1322 counterevidence candidates and 15691 unresolved. These are triage outcomes, not human ground truth. Earlier AI-assisted classifications and automated model attempts remain separately documented; exact model environment and invocation history are incomplete.

## 7. Earlier experiments and outstanding checks

Earlier feasibility, sampling, extension, context consistency and similarity pilots are preserved separately. Consult audit/script_arguments.csv, docs/PORTABILITY.md and their corresponding experiment.json files for arguments. Their complete historical command sequence has not been established, and some required raw context or similarity inputs are outside this package. Do not treat the steps above as a tested replay of all historical experiments.

Before claiming independent replication: verify the publisher checksum directly if required; inventory all raw group ZIPs on ENUCC; retain access to the original plan/stage (located and hashed on 13 December 2026; separate backup outside scope); recover final array job scripts if available; verify required model/validation inputs; test the guide in a new workspace; compare recorded and reproduced counts and document discrepancies. Full independent reproduction is outstanding. No original scripts or identifiers were changed.
