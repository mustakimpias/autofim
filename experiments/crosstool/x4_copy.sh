#!/bin/bash
# Copy X4 outputs and per-arm daemon logs to $1 (run inside the lab distro).
out="$1"
cp /root/x4_out/* "$out"/
for a in /var/lib/x4/*_t*; do
  b=$(basename "$a"); mkdir -p "$out/logs/$b"; cp "$a/daemon.log" "$out/logs/$b/" 2>/dev/null
done
echo copied
