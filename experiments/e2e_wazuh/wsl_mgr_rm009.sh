#!/usr/bin/env bash
# remove the failed manual-install Windows agent so the official install can enrol cleanly
/var/ossec/bin/manage_agents -r 009 >/dev/null 2>&1 || true
/var/ossec/bin/agent_control -l | grep -E "win-sandbox|ID: 00[0-9]" | head -3
