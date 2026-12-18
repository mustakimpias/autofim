#!/usr/bin/env bash
# Manager side: ensure bridge rules loaded; collect alerts. Usage: x_mgr.sh rules|collect
set -uo pipefail
REPO=/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM
case "$1" in
  rules) bash $REPO/experiments/e2e_wazuh/wsl_fix_rules.sh && systemctl restart wazuh-manager && sleep 10 && systemctl is-active wazuh-manager ;;
  collect) D=$REPO/datasets/raw/x_wsl; mkdir -p $D; cp /var/ossec/logs/alerts/alerts.json $D/manager_alerts.json ;;
esac
