#!/bin/bash
#SBATCH --job-name=codeql_test
#SBATCH --partition=short
#SBATCH --cpus-per-task=2
#SBATCH --mem=8G
#SBATCH --time=00:15:00
#SBATCH --output=gitskills/logs/test_%j.log

set -euo pipefail

module load apps/anaconda3/2024.10/bin
export PATH="$HOME/gitskills/tools/codeql:$PATH"

cd "$HOME/gitskills/test"

echo "=== COMPUTE NODE ==="
hostname

echo "=== VERSIONS ==="
python --version
codeql version

echo "=== DATABASE CREATION ==="
codeql database create "db_$SLURM_JOB_ID" \
  --language=python \
  --source-root=source \
  --build-mode=none \
  --threads="$SLURM_CPUS_PER_TASK"

echo "=== ANALYSIS ==="
codeql database analyze "db_$SLURM_JOB_ID" \
  codeql/python-queries@1.9.2 \
  --format=sarif-latest \
  --output="results_$SLURM_JOB_ID.sarif" \
  --threads="$SLURM_CPUS_PER_TASK"

echo "=== TEST COMPLETE ==="
