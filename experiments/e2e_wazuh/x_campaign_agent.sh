#!/usr/bin/env bash
# A*-revision agent-side steps. Usage: x_campaign_agent.sh <step> [arg]
set -uo pipefail
REPO=/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM
X="python3 /opt/autofim-src/experiments/e2e_wazuh/x_run.py"
OUT=/root/x_out
refresh() { cp -r $REPO/src $REPO/experiments /opt/autofim-src/ 2>/dev/null; cp -r /opt/autofim-src/src/autofim /opt/autofim/ 2>/dev/null; }
case "$1" in
  prep)  # fresh outputs: archive+truncate the bridge journal, record run start (alerts before it are ignored)
    refresh
    if [ -d $OUT ]; then mv $OUT $OUT.prev.$(date +%s); fi; mkdir -p $OUT
    if [ -s /var/lib/autofim/bridge.json ]; then cp /var/lib/autofim/bridge.json /var/lib/autofim/bridge.json.prev.$(date +%s); : > /var/lib/autofim/bridge.json; fi
    $X ensure_user --out $OUT || { echo "PREP FAILED: attacker-writable bases not ready"; exit 3; }
    sleep 5   # let attribute events from chown drain before the run start mark
    date +%s.%N > $OUT/run_start.txt ;;
  static)  # install explicit+recursive+wildcard with the given syscheck frequency
    systemctl stop autofim 2>/dev/null
    cd /opt/autofim-src/experiments/e2e_wazuh && python3 lab_conf.py all --frequency "${2:-43200}"
    sleep 20 ;;
  a1) $X a1 --arm "$2" --out $OUT --n 30 ;;
  autofim_up)  # start AutoFIM managing /lab/auto with the bridge
    systemctl restart autofim; sleep 12; systemctl is-active autofim; tail -2 /var/lib/autofim/metrics.jsonl ;;
  a2) $X a2 --out $OUT --triggers 10 --interval 60 --tag "${2:-a2}" ;;
  collect)
    sleep 30
    D=$REPO/datasets/raw/x_wsl; mkdir -p $D
    cp $OUT/*.csv $OUT/run_start.txt $D/ 2>/dev/null
    cp /var/lib/autofim/metrics.jsonl $D/autofim_metrics.jsonl 2>/dev/null
    cp /var/lib/autofim/bridge.json $D/autofim_bridge.jsonl 2>/dev/null
    cp /var/ossec/logs/ossec.log $D/agent_ossec.log 2>/dev/null ;;
esac
