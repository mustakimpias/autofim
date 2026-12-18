#!/usr/bin/env bash
# E5: events during agent restart.  A writer creates/modifies/deletes uniquely
# named files every PERIOD seconds in a monitored dir while the agent is
# restarted R times.  Records op times, restart start/end and the time syscheck
# logged that real-time monitoring started again.
set -euo pipefail
R=${R:-20}; DIR=${DIR:-/lab/explicit}; PERIOD=${PERIOD:-0.1}
OUT=${OUT:-/root/autofim_e2e}; mkdir -p "$OUT"
echo "seq,op,path,t_op_ns" > "$OUT/e5_ops.csv"
echo "rep,t_restart_cmd_ns,t_restart_ret_ns,t_rt_started_ns" > "$OUT/e5_restarts.csv"
( i=0; while [[ ! -f "$OUT/STOP" ]]; do
    i=$((i+1)); f="$DIR/e5_$i.txt"
    echo a > "$f";  echo "$i,create,$f,$(date +%s%N)" >> "$OUT/e5_ops.csv"
    sleep "$PERIOD"
    if (( i % 2 == 0 )); then rm -f "$f"; echo "$i,delete,$f,$(date +%s%N)" >> "$OUT/e5_ops.csv"; fi
  done ) &
W=$!
sleep 20
for r in $(seq 1 "$R"); do
  off=$(stat -c %s /var/ossec/logs/ossec.log)
  t0=$(date +%s%N); systemctl restart wazuh-agent; t1=$(date +%s%N)
  t2=""
  for k in $(seq 1 600); do
    if tail -c +$((off+1)) /var/ossec/logs/ossec.log | grep -q "Real-time file integrity monitoring started"; then t2=$(date +%s%N); break; fi
    sleep 0.1
  done
  echo "$r,$t0,$t1,$t2" >> "$OUT/e5_restarts.csv"
  sleep 30
done
touch "$OUT/STOP"; wait $W; rm -f "$OUT/STOP"
