#!/bin/bash
#SBATCH --job-name=python_census
#SBATCH --partition=nodes
#SBATCH --cpus-per-task=8
#SBATCH --mem=24G
#SBATCH --time=1-00:00:00
#SBATCH --output=gitskills/logs/python_census_%j.log
set -eo pipefail
cd "$HOME/gitskills"
module load apps/anaconda3/2024.10/bin
# Use a dedicated environment, not packages from the original CodeQL study.
PYTHON="$HOME/gitskills/tools/bandit_env/bin/python"
STAGE="$HOME/gitskills/data/python_census.sqlite"
OUT="$HOME/gitskills/results/python_census"
mkdir -p "$OUT"
# Temporary batches are removed on normal exit; prefer node-local temporary storage.
SCRATCH="${SLURM_TMPDIR:-${TMPDIR:-/tmp}}"
"$PYTHON" "$HOME/gitskills/scripts/gitskills_python_census.py" scan \
  --stage "$STAGE" --output "$OUT" --workers "$SLURM_CPUS_PER_TASK" \
  --batch-size 250 --scratch "$SCRATCH" "$@"
