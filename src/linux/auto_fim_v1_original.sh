#!/usr/bin/env bash
# ORIGINAL AutoFIM v1 prototype by Mustakim Pias, preserved verbatim for the
# audit and baseline experiments.  Do NOT deploy: see AUDIT.md for defects.
# (Only change for laboratory runs: BASE_DIR / OSSEC_CONF may be overridden
#  through environment variables AUTOFIM_BASE / AUTOFIM_CONF.)

BASE_DIR="${AUTOFIM_BASE:-/home/mustakim-pias}"
OSSEC_CONF="${AUTOFIM_CONF:-/var/ossec/etc/ossec.conf}"

TMP_CONF="/tmp/ossec.conf.autofim.$$"
BLOCK_FILE="/tmp/autofim_block.$$"

AUTOFIM_START="<!-- AUTOFIM_START -->"
AUTOFIM_END="<!-- AUTOFIM_END -->"

DIRS=$(find "$BASE_DIR" -mindepth 1 -maxdepth 1 -type d | sort)

{
  echo "    $AUTOFIM_START"

  for d in $DIRS; do
    echo "    <directories realtime=\"yes\" recursion_level=\"256\">$d</directories>"
  done

  echo "    $AUTOFIM_END"

} > "$BLOCK_FILE"

awk -v blkfile="$BLOCK_FILE" \
    -v start="$AUTOFIM_START" \
    -v end="$AUTOFIM_END" '
  BEGIN {
    while ((getline line < blkfile) > 0)
      block = block line ORS
    skip = 0
  }

  index($0,start) {
    print block
    skip = 1
    next
  }

  skip && index($0,end) {
    skip = 0
    next
  }

  skip {
    next
  }

  {
    print
  }

' "$OSSEC_CONF" > "$TMP_CONF"

mv "$TMP_CONF" "$OSSEC_CONF"

rm -f "$BLOCK_FILE"

systemctl restart wazuh-agent
