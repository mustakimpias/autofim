#!/usr/bin/env bash
# E3: file-event detection latency in an already-monitored directory.
# Run on the AGENT as root (variant 'explicit' or 'recursive' installed).
set -euo pipefail
N=${N:-100}; DIR=${DIR:-/lab/explicit}; GAP=${GAP:-3}
OUT=${OUT:-/root/autofim_e2e/e3_ops.csv}
mkdir -p "$(dirname "$OUT")"; echo "trial,op,path,t_op_ns" > "$OUT"
for i in $(seq 1 "$N"); do
  f="$DIR/e3_trial_${i}.txt"
  echo one > "$f";       echo "$i,create,$f,$(date +%s%N)" >> "$OUT"; sleep "$GAP"
  echo two >> "$f";      echo "$i,modify,$f,$(date +%s%N)" >> "$OUT"; sleep "$GAP"
  rm -f "$f";            echo "$i,delete,$f,$(date +%s%N)" >> "$OUT"; sleep "$GAP"
done
