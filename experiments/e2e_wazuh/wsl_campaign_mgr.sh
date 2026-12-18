#!/usr/bin/env bash
# Manager-side steps. Usage: wsl_campaign_mgr.sh rules|collect
set -euo pipefail
REPO=/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM
case "$1" in
  rules)
    bash $REPO/experiments/e2e_wazuh/wsl_fix_rules.sh && systemctl restart wazuh-manager && sleep 10 && systemctl is-active wazuh-manager; exit $?
    if ! grep -q 100500 /var/ossec/etc/rules/local_rules.xml; then
      sed -n '/<group/,/<\/group>/p' $REPO/configs/wazuh_bridge_rules.xml >> /var/ossec/etc/rules/local_rules.xml
    fi
    /var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager && sleep 10 && systemctl is-active wazuh-manager
    ;;
  collect)
    D=$REPO/datasets/raw/e2e_wsl; mkdir -p $D
    cp /var/ossec/logs/alerts/alerts.json $D/manager_alerts.json
    cp /var/ossec/logs/ossec.log $D/manager_ossec.log
    /var/ossec/bin/wazuh-control info > $D/manager_version.txt
    ;;
esac
