#!/usr/bin/env bash
# Replace the AutoFIM bridge rule group in local_rules.xml and validate (no restart).
set -euo pipefail
F=/var/ossec/etc/rules/local_rules.xml
REPO=/mnt/c/Users/HP/Documents/AutoFIM-Research/AutoFIM
python3 - "$F" "$REPO/configs/wazuh_bridge_rules.xml" <<'PY'
import re, sys
f, src = sys.argv[1], sys.argv[2]
s = open(f).read()
s = re.sub(r'\n?<group name="autofim,syscheck_bridge,">.*?</group>\n?', "\n", s, flags=re.S)
blk = re.search(r'<group name="autofim,syscheck_bridge,">.*?</group>', open(src).read(), re.S).group(0)
open(f, "w").write(s.rstrip() + "\n\n" + blk + "\n")
PY
grep -c 'id="1005' "$F"
/var/ossec/bin/wazuh-analysisd -t && echo "rules OK (not yet loaded)"
