#!/usr/bin/env bash
# Agent-side steps of the WSL2 end-to-end campaign. Usage: wsl_campaign_agent.sh <step>
set -euo pipefail
REPO=/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM
RUN="python3 /opt/autofim-src/experiments/e2e_wazuh/e2e_run.py --out /root/e2e"
case "$1" in
  native) $RUN native --n 20 --spacing 15 ;;
  e3)     $RUN e3 --n 100 ;;
  e5)     $RUN e5 --n 20 ;;
  install_autofim)
    cd /opt/autofim-src/experiments/e2e_wazuh && python3 lab_conf.py autofim --frequency 300
    # bridge forwarding: logcollector localfile outside the managed block
    python3 - <<'PY'
p = "/var/ossec/etc/ossec.conf"; s = open(p).read()
blk = """  <localfile>
    <log_format>json</log_format>
    <location>/var/lib/autofim/bridge.json</location>
    <only-future-events>no</only-future-events>
  </localfile>
"""
if "/var/lib/autofim/bridge.json" not in s:
    i = s.rindex("</ossec_config>"); s = s[:i] + blk + s[i:]; open(p, "w").write(s)
PY
    bash /opt/autofim-src/src/linux/install.sh >/dev/null
    install -o root -g root -m 0600 /opt/autofim-src/experiments/e2e_wazuh/e2e_policy.json /etc/autofim/policy.json
    install -d -m 0755 /lab/auto
    systemctl restart wazuh-agent; sleep 5
    systemctl restart autofim; sleep 10
    systemctl is-active autofim; tail -3 /var/lib/autofim/metrics.jsonl
    ;;
  autofim) $RUN autofim --n 20 --spacing 15 ;;
  e5b)     $RUN e5b --n 10 ;;
  wildcard300)   # wildcard arm with a correctly applied 300 s syscheck frequency
    systemctl stop autofim || true
    cp -r /mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/src /mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/experiments /opt/autofim-src/
    cp -r /opt/autofim-src/src/autofim /opt/autofim/
    cd /opt/autofim-src/experiments/e2e_wazuh && python3 lab_conf.py all --frequency 300
    sed -n '/<syscheck>/,/<\/syscheck>/p' /var/ossec/etc/ossec.conf | grep -E 'frequency|directories'
    date +%s.%N > /root/wild_start
    ARMS=wildcard RUN_TAG=v PHASE_NAME=wild300 python3 /opt/autofim-src/experiments/e2e_wazuh/e2e_run.py native --out /root/e2e_wild --n 20 --spacing 15
    sleep 20
    D=$REPO/datasets/raw/e2e_wsl_wild300; mkdir -p $D
    cp /root/e2e_wild/*.csv /root/wild_start $D/; cp /var/ossec/logs/ossec.log $D/agent_ossec.log; cp /var/ossec/etc/ossec.conf $D/agent_ossec.conf
    ;;
  healthcheck)   # regression check of the fixed readiness marker: empty managed block
    cd /opt/autofim-src/experiments/e2e_wazuh && python3 lab_conf.py autofim
    ;;
  rerun)   # bridge rules loaded on the manager: AutoFIM arm + E5b again, fresh names
    cp /mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/experiments/e2e_wazuh/e2e_run.py /opt/autofim-src/experiments/e2e_wazuh/e2e_run.py
    : > /var/lib/autofim/bridge.json.mark; date +%s.%N > /root/rerun_start
    RUN_TAG=b python3 /opt/autofim-src/experiments/e2e_wazuh/e2e_run.py autofim --out /root/e2e_rerun --n 20 --spacing 15
    RUN_TAG=b python3 /opt/autofim-src/experiments/e2e_wazuh/e2e_run.py e5b --out /root/e2e_rerun --n 10
    sleep 30
    D=$REPO/datasets/raw/e2e_wsl_rerun; mkdir -p $D
    cp /root/e2e_rerun/*.csv $D/; cp /root/rerun_start $D/
    cp /var/lib/autofim/metrics.jsonl $D/autofim_metrics.jsonl; cp /var/lib/autofim/audit.jsonl $D/autofim_audit.jsonl
    cp /var/lib/autofim/bridge.json $D/autofim_bridge.jsonl; cp /var/ossec/logs/ossec.log $D/agent_ossec.log
    ;;
  collect)
    D=$REPO/datasets/raw/e2e_wsl; mkdir -p $D
    cp /root/e2e/*.csv $D/
    cp /var/lib/autofim/metrics.jsonl $D/autofim_metrics.jsonl
    cp /var/lib/autofim/audit.jsonl $D/autofim_audit.jsonl 2>/dev/null || true
    cp /var/lib/autofim/bridge.json $D/autofim_bridge.jsonl 2>/dev/null || true
    cp /var/ossec/logs/ossec.log $D/agent_ossec.log
    cp /var/ossec/etc/ossec.conf $D/agent_ossec.conf
    /var/ossec/bin/wazuh-control info > $D/agent_version.txt
    uname -a > $D/agent_uname.txt; nproc >> $D/agent_uname.txt; free -m >> $D/agent_uname.txt
    ;;
esac
