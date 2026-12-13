# Running the original scripts on another machine

The original analysis scripts are retained unchanged to preserve recorded SHA-256 checksums. Windows paths are defaults, not requirements, for scripts accepting explicit path arguments. Run commands from the repository root and use a separate writable working directory. Do not execute extracted dataset source code.

## Windows pilot example (PowerShell)

```powershell
python scripts/gitskills_codeql_pilot.py --database "D:/data/agent_skills_release.db" --workspace "D:/research/work" --codeql "D:/tools/codeql/codeql.exe" --sample-size 10 --seed 42 --threads 2
```

This is a feasibility pilot example, not the full census command or proof that the original experiment used these exact arguments. The pilot checks CodeQL 2.27.6 and uses `codeql/python-queries@1.9.2`.

## Census preparation and Bandit (Linux shell)

```bash
mkdir -p "$HOME/gitskills-work"
WORK="$HOME/gitskills-work"
DATASET="/absolute/path/to/agent_skills_release.db"
python scripts/gitskills_python_census.py prepare --database "$DATASET" --output "$WORK"
```

The exact output directory contents should be checked before scanning. The recorded stage is named `python_census.sqlite`. The script specifies Bandit 1.9.4.

```bash
python scripts/gitskills_python_census.py scan --stage "$WORK/python_census.sqlite" --output "$WORK/bandit" --workers 4 --batch-size 250
```

Worker count here is an example; the original ENUCC submission uses SLURM_CPUS_PER_TASK. Retain actual experiment metadata for historical parameters.

## ENUCC and full CodeQL census

The shell submission scripts target the university's Slurm environment and use `$HOME/gitskills`; they are historical job scripts, not general installation scripts. The aggregation script `scripts/enucc/aggregate_census_full.py` has no CLI path override and expects `/mnt/scratch/users/$USER/gitskills/codeql_census`, a sibling `codeql_pilot_v2` directory and `codeql_plan.sqlite`. Run on a compatible layout or adapt a separate version with a documented diff. Do not overwrite original evidence.

The v2 census driver exposes `plan`, `smoke`, and `scan` subcommands. Inspect their help before use:

```bash
python scripts/enucc/gitskills_codeql_census_v2.py plan --help
python scripts/enucc/gitskills_codeql_census_v2.py smoke --help
python scripts/enucc/gitskills_codeql_census_v2.py scan --help
```

The final statistics script accepts `--root` and `--output`, but enforces the historical plan checksum and expected counts. It also requires the original population database and batch evidence. A newly generated plan may not satisfy that checksum; this must be investigated, not bypassed.

## Review

The deterministic review accepts `--evidence` or `--archive` and `--output`. It is not independent human validation. Automated model review scripts have additional model and endpoint requirements; their outcomes must retain their provenance.

## Status

These examples and the accompanying argument inventory are derived from static inspection, not an end-to-end rerun. Dependency versions, dataset checksum, full batch execution sequence, completeness of raw inputs, and public-release privacy/licensing checks remain outstanding. No historical script or result has been edited. Keep the repository private until these checks are complete.
