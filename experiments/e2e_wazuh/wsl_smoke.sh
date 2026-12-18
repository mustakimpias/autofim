#!/usr/bin/env bash
# Smoke test: create/modify/delete a file in a real-time root and print times.
set -euo pipefail
f=/lab/explicit/smoke_$(date +%s).txt
echo one > "$f"; echo "create $(date +%s.%N) $f"; sleep 3
echo two >> "$f"; echo "modify $(date +%s.%N)"; sleep 3
rm -f "$f";       echo "delete $(date +%s.%N)"; sleep 5
echo "$f"
