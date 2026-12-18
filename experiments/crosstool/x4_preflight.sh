#!/bin/bash
# X4 preflight: record kernel capabilities that decide which arms can run.
echo "kernel: $(uname -r)"
[ -e /sys/kernel/btf/vmlinux ] && echo "btf: yes" || echo "btf: NO (tetragon arm will be skipped)"
if command -v auditctl >/dev/null; then auditctl -s >/dev/null 2>&1 && echo "audit: yes" || echo "audit: NO (auditd arm will be skipped)"; else echo "audit: auditctl not installed"; fi
echo "inotify max_user_watches: $(cat /proc/sys/fs/inotify/max_user_watches)"
for t in osqueryd auditbeat tetragon auditctl; do printf '%-10s %s\n' "$t" "$(command -v $t || echo missing)"; done
systemctl is-active wazuh-agent 2>/dev/null | sed 's/^/wazuh-agent: /'
