#!/usr/bin/env bash
grep -E "win-sandbox|009|remoted" /var/ossec/logs/ossec.log | tail -15
grep -c '"name":"win-sandbox"' /var/ossec/logs/alerts/alerts.json || true
