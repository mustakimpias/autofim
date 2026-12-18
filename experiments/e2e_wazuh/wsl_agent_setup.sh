#!/usr/bin/env bash
# Copy the AutoFIM sources to a root-owned location inside the agent instance
# and install the E1 baseline monitoring configuration.
set -euo pipefail
SRC=/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM
install -d -o root -g root -m 0755 /opt/autofim-src
rm -rf /opt/autofim-src/*
cp -r "$SRC/src" "$SRC/experiments" "$SRC/configs" /opt/autofim-src/
chown -R root:root /opt/autofim-src && chmod -R go-w /opt/autofim-src
python3 --version
python3 -c 'import watchdog, sys; print("watchdog ok")'
cd /opt/autofim-src/experiments/e2e_wazuh
python3 lab_conf.py "${1:-all}" --frequency "${2:-300}"
grep -n -A6 'AUTOFIM_START' /var/ossec/etc/ossec.conf
grep -n '<frequency>' /var/ossec/etc/ossec.conf | head -2
grep -E 'Real-time file integrity monitoring started|Directory set for real time' /var/ossec/logs/ossec.log | tail -4
