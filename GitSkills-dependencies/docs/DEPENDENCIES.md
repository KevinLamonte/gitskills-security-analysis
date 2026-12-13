# Software dependencies and recorded environments

The following versions come from the archived experiment metadata and job logs, not from a new installation. Use separate environments for the Bandit census and statistical analysis. These instructions have not been executed against the full dataset.

| Component | Recorded version | Evidence in repository |
|---|---|---|
| Windows Python | 3.12.4 | `results/bandit/experiment.json` |
| Windows SQLite (Python module) | 3.45.3 | `results/bandit/experiment.json` |
| ENUCC Python | 3.12.7 | `execution/logs/final_analysis_208698.log` |
| ENUCC environment module | apps/anaconda3/2024.10/bin | `scripts/enucc/run_python_census.sh` |
| Bandit | 1.9.4 | `results/bandit/experiment.json` |
| CodeQL CLI | 2.27.6 | `results/census_and_reuse/` and `scripts/gitskills_codeql_pilot.py` |
| CodeQL Python query pack | 1.9.2 | `scripts/gitskills_codeql_pilot.py` |
| pandas | 2.2.2 | `results/final_analysis/models/model_audit.json` |
| NumPy | 1.26.4 | Same model audit |
| SciPy | 1.13.1 | Same model audit |
| statsmodels | 0.14.2 | Same model audit |

## Bandit environment (Windows)

With Python 3.12.4 installed, from the repository root in PowerShell:

```powershell
python -m venv .venv-bandit
.\.venv-bandit\Scripts\python.exe -m pip install -r requirements-bandit.txt
.\.venv-bandit\Scripts\python.exe -m bandit --version
.\.venv-bandit\Scripts\python.exe -c "import sys, sqlite3; print(sys.version); print(sqlite3.sqlite_version)"
```

The requirements file records the package list from the Bandit experiment, including pip. Installation availability has not been tested. SQLite is supplied by the Python runtime, not installed with pip.

## Statistical analysis (ENUCC)

The original job scripts use the Anaconda module above and Slurm. Check the module and package versions before running. On another system use Python 3.12.7 and a separate environment, for example:

```bash
python -m venv .venv-statistics
source .venv-statistics/bin/activate
python -m pip install -r requirements-statistics.txt
python -c 'import pandas,numpy,scipy,statsmodels; print(pandas.__version__,numpy.__version__,scipy.__version__,statsmodels.__version__)'
```

The statistical requirements pin the four recorded direct dependencies; the complete transitive environment was not recovered. Do not describe this as a full lockfile.

## CodeQL

Install the separately distributed CodeQL CLI 2.27.6, including the Python extractor, subject to its licensing terms. Put the executable on PATH or supply the explicit executable path to the scripts. Verify and obtain the specified pack:

```bash
codeql version
codeql pack download codeql/python-queries@1.9.2
codeql resolve languages
codeql resolve packs
```

The original census used build mode `none`. The CLI and pack are not Python packages. The commands above are proposed setup commands, not a verified reproduction run. Do not substitute newer versions silently.

## Automated review (optional historical stage)

The automated review scripts use a local Ollama service. The GPU review log records `qwen2.5-coder:7b` with displayed digest prefix `dae161e27b0e` (`execution/logs/gpu_review_209291.log`). The complete digest and exact Ollama version have not been established from the inspected records. One earlier log records a missing Ollama executable. The model-assisted outputs are provisional, not human validation. The deterministic review is a separate stage and does not require starting the model server.

## Remaining checks

The dependency lists are based on the original records. Installation, complete transitive dependency resolution, exact cluster module contents, dataset checksum and full end-to-end reproduction remain unverified. Preserve original scripts and logs; record any environment deviations on a new run.
