#!/bin/bash
# O1-O4 campaign inside the lab distro (run as root). Copies outputs to the project.
set -u
OUT=/root/osq_out
D=/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/datasets/raw/osq_wsl
echo "start $(date -Is)"
python3 /mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM/experiments/osquery/osq_run.py --seeds 2 --out "$OUT"
rc=$?
echo "osq_run exit=$rc $(date -Is)"
rm -rf "$D"; mkdir -p "$D"; cp -r "$OUT"/. "$D"/ && echo "copied to $D"
uname -r > "$D/kernel.txt"; /opt/osquery/bin/osqueryd --version >> "$D/kernel.txt" 2>&1
grep PRETTY /etc/os-release >> "$D/kernel.txt"
echo "OSQ_ALL done rc=$rc"
