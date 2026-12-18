#!/usr/bin/env bash
l=$(grep '^009 ' /var/ossec/etc/client.keys | head -1)
echo "mgr sha16=$(printf '%s' "$l" | sha256sum | cut -c1-16 | tr a-f A-F)"
grep -n crypto /var/ossec/etc/ossec.conf || echo "mgr: no crypto_method set (default)"
