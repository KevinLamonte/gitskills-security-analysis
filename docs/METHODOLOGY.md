# Research methodology

This document describes the recorded experiments in the private reproducibility package. It is a retrospective description, not evidence of a fresh execution. Paths below are relative to the repository root.

## Scope and units of analysis

The investigation addresses security alert prevalence, exact reuse of skills and Python files, and differences between similar or identically described skills. The source is the GitSkills SQLite release (https://zenodo.org/records/21875637), recorded as 44,388,249,600 bytes. The original download checksum still needs to be recovered. A skill location, a distinct skill hash, a Python file occurrence, a distinct Python hash and an individual scanner alert are different units and must not be combined into a single denominator.

## 1. Python population and reuse groups

The census selects file entries from `artifact_siblings` with a case-insensitive `.py` suffix, a nonempty hash, fetched nonempty content and positive size. It excludes macOS metadata paths and content containing null characters. The exact SQL is recorded in `results/census_and_reuse/python_census.json`. The preparation script selects the first valid source by SQLite rowid for each hash and verifies the Git blob identity; unsuccessful hashes are not replaced. The frame contains 444,407 occurrences and 318,388 hashes; 317,385 hashes have verified sources and 1,003 do not.

Reuse is defined by the number of distinct recorded repositories containing the same Python hash:

| Group | Repositories | Frame hashes | Verified hashes |
|---|---:|---:|---:|
| A | 1 | 295,206 | 294,209 |
| B | 2–10 | 21,000 | 20,994 |
| C | 11–100 | 2,107 | 2,107 |
| D | Over 100 | 75 | 75 |

Implementation: `scripts/gitskills_python_census.py`; evidence: `results/census_and_reuse/python_census.json`, `results/final_census_aggregation.txt`.

## 2. Security scanning

### Bandit

Bandit 1.9.4 analyses one verified file per hash, without inter-file context. Recorded settings are batches of 250, default tests, `--ignore-nosec` and `--exit-zero`, without severity or confidence filtering. The final summary records 315,326 resolved files, 118,317 flagged files, 197,009 without alerts, 2,059 scan errors and 1,003 unverified sources. The resolved alert-positive proportion is 37.52%. Errors and unverified sources are not negatives.

Evidence: `results/bandit/experiment.json`, `results/bandit/summary.json`.

### CodeQL

Earlier feasibility, stratified and extension runs are retained separately from the final census. The final ENUCC census uses CodeQL CLI 2.27.6, `codeql/python-queries@1.9.2`, build mode `none`, four workers and two threads per worker. It uses selected source contexts and mapped target alerts rather than treating every occurrence of a reused hash as separately scanned. The aggregation checks batch coverage, configuration consistency, context gaps and overlaps, and duplicate targets.

The final aggregation records 208 validated batches, 103,485 contexts and 317,385 unique target hashes. Of these, 310,277 are resolved, including 8,742 flagged and 301,535 with no mapped alert. A further 7,108 are unresolved, of which 76 nevertheless have mapped alerts. The resolved rate is 8,742 / 310,277 = 2.8175%; the observed proportion over verified targets is 8,818 / 317,385 = 2.7783%. Neither is a confirmed vulnerability rate. Bandit and CodeQL results are not interchangeable because the tools, scope and denominators differ.

Implementation: `scripts/enucc/gitskills_codeql_census_v2.py`, `scripts/enucc/aggregate_census_full.py`, `scripts/enucc/extract_census_findings.py`. Evidence: `results/final_census_aggregation.txt`, `results/final_analysis/pipeline_audit.json`, `results/final_analysis/security_validation.json`. The latter records 17,482 resolved mapped security alerts and rule-level severity, not case-specific CVSS.

## 3. Association between reuse and security alerts

Compare resolved CodeQL alert-positive proportions across reuse groups. The exploratory regression uses groups A–C only (310,202 resolved targets); group D's 75 resolved targets have no mapped alerts and are excluded from the models. The 7,108 unresolved targets are also excluded. Three models are recorded: reuse group alone, reuse group plus log2 file size, and reuse group plus a four-degree-of-freedom cubic spline of log2 size. Group A is the reference; covariance is clustered by representative repository. The estimates describe associations, not causation, and clustering does not remove all dependence or confounding.

Implementation: `scripts/enucc/model_census_reuse.py`. Evidence: `results/final_analysis/models/model_audit.json`, `descriptive.csv` and `odds_ratios.csv` in the same directory.

## 4. Exact skill reuse and composition

The skill analysis uses exact recorded `SKILL.md` filenames, valid 40-character hexadecimal hashes and nonempty repository/path values. Hashes are case-normalised; distinct hash/repository/path combinations are counted. Skill hashes are recorded metadata, not independently recomputed from full text. Cross-repository reuse means the same recorded hash occurs in more than one repository; it does not establish copying direction, execution or identical folder content.

The summary reports 3,742,828 eligible locations, 1,844,777 distinct skill hashes, and 302,450 cross-repository hashes (16.395%). The composition analysis compares 1,008 eligible cross-repository pairs, finding 126 with different recorded file inventories and 11 with different recorded Python inventories. The security comparison selects all 11 differing Python inventories (22 contexts), requiring verification of recorded Python files. Missing Python is not evidence of zero vulnerabilities.

Implementation: `scripts/gitskills_skill_reuse.py`, `scripts/gitskills_composition_comparison.py`, `scripts/gitskills_composition_security.py`. Evidence: `results/skill_reuse/experiment.json`, `summary.json` in that directory, `results/composition/summary.json`, `results/composition_security/experiment.json`.

## 5. Modified copies and context consistency

The earlier similarity validation pilot samples 30 candidate hashes from five similarity bands for `skill-creator/scripts/init_skill.py` (seed 46; allocations 5, 10, 5, 5, 5 in descending similarity bands). The reference is not assumed to be the original. Recorded line diffs may omit line-ending differences. Evidence: `validation/pilot/experiment.json`.

The expanded clone search uses 500 seeds from each resolved alert outcome (seed 49), same-basename candidates, a cap of 25 candidates per seed, minimum byte ratio 0.7, maximum file size 262,144 bytes, and 50–50,000 tokens. Similarity is multiset token-shingle Jaccard (five-token shingles); primary threshold 0.8. Of 6,173 candidate pairs, 5,626 are scored and 556 meet the primary threshold: 249 both flagged, 289 neither flagged, 18 discordant. This is a heuristic, outcome-stratified, capped search, not a population estimate of modified copies. Threshold sensitivity is recorded at 0.7, 0.8, 0.9 and 0.95. Pairs are undirected; differences cannot establish chronology or causation.

The separate context consistency analysis compares mapped rule-count signatures for repeated hashes across existing selected contexts: 323 cross-repository repeated hashes, of which 315 have all-zero alerts and eight have identical positive rule counts. This does not establish consistency across all possible contexts.

Implementation: `scripts/gitskills_similarity_validation_pilot.py`, `scripts/enucc/clone_similarity_pilot.py`, `scripts/enucc/gitskills_context_consistency.py`. Evidence: `results/final_analysis/clones/pilot_audit.json`, `threshold_summary.csv` in the same directory, `results/context_consistency/summary.json`.

## 6. Validation and false positives

Earlier local static assessments record 48 classifications (19 confirmed, 17 false positive, 10 potential, two unverified); the stratified file explicitly documents AI-assisted static review. They are not independent human ground truth or a representative estimate of census false positives. The later 240-file evidence sample covers 442 alerts; the human classification fields are blank. The full review prepared evidence for 8,818 files and 17,626 alerts with zero recorded extraction failures or unmatched SARIF locations. Preparing evidence does not constitute human validation.

Deterministic triage processes all 17,626 alerts: 613 risk patterns observed, 1,322 counterevidence candidates and 15,691 unresolved. These labels describe syntactic evidence, not confirmed true or false positives. The verification summary records 47 source parse issues. The automated and benchmark review attempts are retained as separate evidence, not a substitute for independent review. A corrected population vulnerability prevalence or false-positive rate cannot be established from these records.

Implementation: `scripts/enucc/full_flagged_review.py`, `scripts/enucc/deterministic_flagged_review.py`, `scripts/enucc/final_file_validation.py`. Evidence: `validation/full_flagged_review/evidence_audit.json`, `validation/deterministic_review/verification_summary.json`, and original validation CSVs under `validation/`. Preserve all academic disclosures and distinguish AI assistance from independent human work.

## 7. Reproduction boundaries

Original scripts, experiment metadata, logs and SHA-256 manifests are retained. Large third-party source packs and the original dataset remain external; retain them securely for verification. The repository is private and student identifiers are unchanged by request. The original scripts were not edited for this document. The observed dataset and plan checksums are documented in DATASET_INTEGRITY.md. A complete environment specification, exact historical command sequence and independent end-to-end rerun remain outstanding. The recorded audits are not equivalent to a fresh replication. Review licensing, sensitive data and university disclosure requirements before any public release.
