#!/usr/bin/env bash
# Give a cloned agent instance its own identity: hostname, Wazuh agent name and
# a fresh enrolment (new key), and clean experiment state.  Usage: <name>
set -euo pipefail
NAME="$1"
systemctl stop autofim wazuh-agent 2>/dev/null || true
sed -i "s/^hostname=.*/hostname=$NAME/" /etc/wsl.conf
: > /var/ossec/etc/client.keys
python3 - "$NAME" <<'PY'
import re, sys
p = "/var/ossec/etc/ossec.conf"; s = open(p).read(); n = sys.argv[1]
if "<agent_name>" in s:
    s = re.sub(r"<agent_name>[^<]*</agent_name>", f"<agent_name>{n}</agent_name>", s)
else:
    s = s.replace("<enrollment>", f"<enrollment>\n        <agent_name>{n}</agent_name>", 1) if "<enrollment>" in s else \
        s.replace("</client>", f"  <enrollment>\n      <enabled>yes</enabled>\n      <agent_name>{n}</agent_name>\n    </enrollment>\n  </client>", 1)
open(p, "w").write(s)
PY
rm -rf /lab/auto/* /var/lib/autofim/journal.json /var/lib/autofim/*.jsonl /var/lib/autofim/bridge.json /root/e2e*
: > /var/ossec/logs/ossec.log
grep -n "agent_name" /var/ossec/etc/ossec.conf
