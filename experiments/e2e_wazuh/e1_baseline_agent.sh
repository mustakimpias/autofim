#!/usr/bin/env bash
# E1/E4 (end-to-end): does each configuration cover files created in NEW
# directories, and after how long?  Run on the AGENT as root, after
# `python3 lab_conf.py all --frequency 300` (and, for the AutoFIM arm, with the
# AutoFIM v2 daemon running with policy e2e_policy.json).
# For each trial i and arm, a new directory is created and files are written at
# fixed offsets after mkdir (0 s, 1 s, 5 s, 30 s); every file name carries the
# trial id so it can be joined with manager alerts.
set -euo pipefail
N=${N:-30}
OUT=${OUT:-/root/autofim_e2e/e1_ops.csv}
mkdir -p "$(dirname "$OUT")"
echo "arm,trial,op,path,t_op_ns" > "$OUT"
now() { date +%s%N; }
arm_dir() {
  case "$1" in
    explicit)  echo "/lab/explicit_sibling_$2" ;;       # new root NOT under any configured dir
    recursive) echo "/lab/parent/new_$2" ;;
    wildcard)  echo "/lab/wild/w_$2/config" ;;          # matches /lab/wild/*/config
    autofim)   echo "/lab/auto/a_$2/config" ;;          # matches AutoFIM policy
  esac
}
for i in $(seq 1 "$N"); do
  for arm in explicit recursive wildcard autofim; do
    d=$(arm_dir $arm "$i")
    mkdir -p "$d"; echo "$arm,$i,mkdir,$d,$(now)" >> "$OUT"
    ( for off in 0 1 5 30; do
        sleep "$off" 2>/dev/null || true
        f="$d/e1_${arm}_${i}_off${off}.txt"
        echo "trial $i" > "$f"; echo "$arm,$i,create,$f,$(now)" >> "$OUT"
      done ) &
  done
  sleep 40
done
wait
echo "done: $OUT  (now wait > frequency seconds before collecting alerts)"
