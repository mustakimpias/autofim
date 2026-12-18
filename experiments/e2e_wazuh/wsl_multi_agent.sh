#!/usr/bin/env bash
# One agent's part of a multi-agent level. Usage: wsl_multi_agent.sh <level> <agent>
set -euo pipefail
LVL="$1"; AG="$2"; OUT=/root/e2e_multi_$LVL
REPO=/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM
RUN_TAG="m${LVL}" python3 /opt/autofim-src/experiments/e2e_wazuh/e2e_run.py autofim --out $OUT --n 20 --spacing 15
sleep 20
D=$REPO/datasets/raw/e2e_multi/N$LVL/$AG; mkdir -p $D
cp $OUT/*.csv $D/
cp /var/lib/autofim/metrics.jsonl $D/autofim_metrics.jsonl
cp /var/lib/autofim/bridge.json $D/autofim_bridge.jsonl 2>/dev/null || true
