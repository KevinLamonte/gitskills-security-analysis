# GitSkills security and reuse analysis

Research evidence package; not a verified public release.

## Dataset
GitSkills dataset: https://zenodo.org/records/21875637. Original SQLite database is not included. The recorded database size is 44,388,249,600 bytes; the observed dataset MD5 and SHA-256 and original census plan checksum are recorded in [Dataset integrity](docs/DATASET_INTEGRITY.md).

## Contents
- scripts/: original local Python scripts; scripts/enucc/: original cluster scripts, including alternate versions.
- results/: recorded outputs and final census aggregation. Earlier partial census snapshots are on the archive branch.
- validation/: original classifications, automated review, deterministic triage, full flagged review indexes and evidence manifests.
- execution/logs/: selected original cluster logs; routine census batch logs are on the archive branch.
- audit/: syntax checks and earlier script audit.
- file_manifest.csv: source archive, member, repository path and SHA-256 for retained source files.

## Documentation
- [Methodology](docs/METHODOLOGY.md)
- [Dependencies](docs/DEPENDENCIES.md)
- [Reproduction guide](docs/REPRODUCTION.md)
- [Portability](docs/PORTABILITY.md)
- [Readability review](docs/CODE_READABILITY.md)
- [Research coverage and limitations](docs/RESEARCH_COVERAGE.md)

## Reproduction status
CodeQL CLI 2.27.6 and codeql/python-queries@1.9.2 are recorded in final census metadata. The earlier Bandit census uses Bandit 1.9.4 (see original scripts and experiment metadata). Preserve original scripts and use separate commits for portability changes. Review argument parsers, experiment metadata and shell job scripts before execution; exact command order, environment dependencies and input paths have not yet been validated end to end. No analysis has been rerun. Syntax checks do not establish analytical correctness.

## Validation limitations
Early local review records contain 48 classifications (19 confirmed, 17 false positive, 10 potential, 2 unverified); these are recorded static assessments, not an independently verified human gold standard. Stratified records explicitly identify AI-assisted review. Full census scanner alerts are not confirmed vulnerabilities. Deterministic triage is not human validation; blank human classifications must remain blank until reviewed. Retain accurate academic disclosure.

## Exclusions and release checks
Original bulky third-party source packs, raw validation case text, nested full flagged source archives and the small census SQLite snapshot from the ENUCC validation upload are not included. Keep originals separately for verification. Earlier v2 selection is retained. Logs and evidence may contain usernames, paths, source excerpts or sensitive values; no comprehensive privacy or licensing audit has been performed. Do not publish until these checks and applicable university disclosure requirements are satisfied.

## Archived evidence
The complete pre-cleanup package, including earlier census snapshots, routine census batch logs, alternate documentation bundles and original package checksums, is preserved on [archive/full-research-evidence](../../tree/archive/full-research-evidence). The archive is the reference for original package integrity checks. Main retains final outputs, validation evidence, scripts and canonical documentation. No research results were recomputed or reclassified during cleanup. Repository visibility should remain private pending privacy and licensing review.

## Script selection
The main branch retains the full census, reuse, composition, clone, context and validation workflows, including supporting sampled experiments used by those analyses. Preliminary scanner timing/smoke job wrappers, the earlier census driver and partial aggregator, and four byte-identical local script copies are on the archive branch. The Python census copies are retained at both documented entry points. Historical audit tables and job scripts may refer to original paths; consult the archive for exact historical layout. No end-to-end replay was performed after pruning.
