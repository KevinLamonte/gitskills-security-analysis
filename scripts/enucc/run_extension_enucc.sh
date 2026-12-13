#!/bin/bash
#SBATCH --job-name=gitskills_extension
#SBATCH --partition=short
#SBATCH --cpus-per-task=8
#SBATCH --mem=32G
#SBATCH --time=04:00:00
#SBATCH --output=logs/extension_%j.log
set -euo pipefail
module load apps/anaconda3/2024.10/bin
cd "$HOME/gitskills"
python -u scripts/gitskills_extension_scan_enucc_v2.py \
  --context data/extension_context_20261207T121823_974412Z \
  --sample data/extension_sample.csv \
  --codeql tools/codeql/codeql \
  --workers 4 --threads 2 "$@"
