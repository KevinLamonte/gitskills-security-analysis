#!/bin/bash
#SBATCH --job-name=gitskills_benchmark
#SBATCH --partition=short
#SBATCH --cpus-per-task=2
#SBATCH --mem=12G
#SBATCH --time=00:30:00
#SBATCH --output=logs/benchmark_%j.log
set -euo pipefail
module load apps/anaconda3/2024.10/bin
cd "$HOME/gitskills"
python -u scripts/gitskills_stratified_scan_enucc.py \
  --context data/stratified_context_20261201T233740_507763Z \
  --sample data/stratified_sample_20261201T233008_140025Z.csv \
  --codeql tools/codeql/codeql \
  --workers 1 --threads "$SLURM_CPUS_PER_TASK" --max-groups 5 --resume
