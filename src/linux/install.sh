#!/usr/bin/env bash
# Install AutoFIM v2 on a Linux Wazuh agent (run as root).
# - code installed root-owned under /opt/autofim (not user-writable)
# - policy in /etc/autofim/policy.json, state in /var/lib/autofim (0700)
# - systemd service runs the hybrid daemon; no cron job, no user-writable script
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"
install -d -o root -g root -m 0755 /opt/autofim
cp -r "$SRC/autofim" /opt/autofim/
chown -R root:root /opt/autofim && chmod -R go-w /opt/autofim
install -d -o root -g root -m 0700 /var/lib/autofim /etc/autofim
[[ -f /etc/autofim/policy.json ]] || install -o root -g root -m 0600 "$SRC/../configs/policy.example.json" /etc/autofim/policy.json
python3 -c 'import watchdog' 2>/dev/null || { echo "install python3-watchdog (apt install python3-watchdog)"; exit 1; }
CONF=/var/ossec/etc/ossec.conf
cp -a "$CONF" "/var/lib/autofim/ossec.conf.pre-autofim.$(date +%s)"
grep -q 'AUTOFIM_START' "$CONF" || echo "markers absent: daemon will insert them (--auto-insert-markers)"
install -o root -g root -m 0644 "$SRC/linux/autofim.service" /etc/systemd/system/autofim.service
systemctl daemon-reload
systemctl enable --now autofim.service
systemctl status --no-pager autofim.service
