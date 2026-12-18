#!/usr/bin/env bash
# Run on the MANAGER as root: extract FIM alerts for /lab paths (and AutoFIM
# bridge alerts, rule 100500-100501) from alerts.json into a JSONL file.
set -euo pipefail
OUT=${OUT:-/root/autofim_e2e/alerts_lab.jsonl}
mkdir -p "$(dirname "$OUT")"
grep -h -E '"path":"/lab/|autofim_bridge' /var/ossec/logs/alerts/alerts.json* > "$OUT" || true
wc -l "$OUT"
chronyc tracking > "$(dirname "$OUT")/manager_chrony.txt" 2>&1 || timedatectl > "$(dirname "$OUT")/manager_time.txt"
