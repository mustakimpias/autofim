#!/bin/bash
# X4 tool installation inside the lab instance (run as root). Requires the
# user's approval for the downloads listed in docs/10. Every artifact is
# checksum-verified before installation; versions are recorded.
#   auditd     - Ubuntu archive (apt, signed)
#   osquery    - GitHub release osquery/osquery (.deb, sha256 from GitHub asset digest)
#   auditbeat  - artifacts.elastic.co (.deb + published .sha512)
#   tetragon   - GitHub release cilium/tetragon (tarball + published .sha256sum)
set -euo pipefail
DL=/opt/x4dl; mkdir -p "$DL"; cd "$DL"
REC=/var/lib/x4/versions.txt; mkdir -p /var/lib/x4; : > "$REC"
AB_VER="${AB_VER:-9.5.7}"

gh_latest() {  # repo -> JSON of latest release
  curl -fsSL -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/$1/releases/latest"
}

echo "== auditd"
apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq auditd >/dev/null
echo "auditd $(dpkg-query -W -f='${Version}' auditd)" >> "$REC"

echo "== osquery"
J=$(gh_latest osquery/osquery)
read -r URL DIG < <(python3 -c 'import json,sys
r=json.load(sys.stdin)
a=[x for x in r["assets"] if x["name"].endswith("linux_amd64.deb") and "dbgsym" not in x["name"]][0]
print(a["browser_download_url"], (a.get("digest") or "").replace("sha256:",""))' <<<"$J")
F=$(basename "$URL"); curl -fsSLo "$F" "$URL"
if [ -n "$DIG" ]; then echo "$DIG  $F" | sha256sum -c -; elif [ "${X4_ALLOW_NODIGEST:-0}" = 1 ]; then echo "WARN: no digest published for $F" | tee -a "$REC"; else echo "ABORT: no published sha256 for $F"; exit 1; fi
dpkg -i "$F" >/dev/null
echo "osquery $(osqueryd --version | awk '{print $NF}') sha256=$(sha256sum "$F" | cut -d' ' -f1)" >> "$REC"
systemctl disable --now osqueryd 2>/dev/null || true

echo "== auditbeat $AB_VER"
F="auditbeat-$AB_VER-amd64.deb"; B="https://artifacts.elastic.co/downloads/beats/auditbeat"
curl -fsSLo "$F" "$B/$F"; curl -fsSLo "$F.sha512" "$B/$F.sha512"
sha512sum -c "$F.sha512"
dpkg -i "$F" >/dev/null
systemctl disable --now auditbeat 2>/dev/null || true
echo "auditbeat $AB_VER sha512=$(cut -d' ' -f1 "$F.sha512")" >> "$REC"

echo "== tetragon"
J=$(gh_latest cilium/tetragon)
TV=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"])' <<<"$J")
F="tetragon-$TV-amd64.tar.gz"; B="https://github.com/cilium/tetragon/releases/download/$TV"
curl -fsSLo "$F" "$B/$F"; curl -fsSLo "$F.sha256sum" "$B/$F.sha256sum"
sha256sum -c "$F.sha256sum"
rm -rf "tetragon-$TV-amd64"; tar -xzf "$F"
( cd "tetragon-$TV-amd64" && ./install.sh ) >/dev/null
systemctl disable --now tetragon 2>/dev/null || true
echo "tetragon $TV sha256=$(cut -d' ' -f1 "$F.sha256sum")" >> "$REC"

echo "== versions"; cat "$REC"
