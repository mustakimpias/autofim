#!/usr/bin/env bash
# Install a pinned Wazuh 4.14.1 package from the official apt repository.
# usage: wsl_install_wazuh.sh manager|agent
set -euo pipefail
ROLE="$1"; VER="4.14.1-1"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl gnupg apt-transport-https lsb-release python3 python3-pip >/dev/null
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg --yes
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
apt-get update -qq
if [ "$ROLE" = manager ]; then
  apt-get install -y -qq "wazuh-manager=$VER" >/dev/null
  systemctl enable --now wazuh-manager
else
  WAZUH_MANAGER="127.0.0.1" WAZUH_AGENT_NAME="autofim-agent" apt-get install -y -qq "wazuh-agent=$VER" >/dev/null
  apt-get install -y -qq python3-watchdog >/dev/null
fi
apt-mark hold "wazuh-$ROLE" >/dev/null
/var/ossec/bin/wazuh-control info
