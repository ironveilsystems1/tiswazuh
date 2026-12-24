#!/usr/bin/env bash
# One line of status. For cron, for the service desk, and for anyone who wants
# to know whether to keep reading.
set -uo pipefail
down=""
for s in wazuh-indexer wazuh-manager wazuh-dashboard filebeat; do
  systemctl is-active --quiet "$s" || down="${down}${down:+,}${s}"
done
l=$(/var/ossec/bin/agent_control -l 2>/dev/null)
n() { printf '%s\n' "$l" | grep -v 'ID: 000' | grep -c "$1"; }
agents=$(n Active); never=$(n 'Never connected'); disc=$(n Disconnected)
disk=$(df --output=pcent / | tail -1 | tr -dc 0-9)
state=OK
[ -n "$down" ] && state=DEGRADED
[ "${disk:-0}" -gt 80 ] && state=DEGRADED
[ "${disc:-0}" -gt 0 ] && state=DEGRADED
line=$(printf '%s  agents active=%s disconnected=%s never=%s  disk=%s%%%s\n' \
  "$state" "$agents" "$disc" "$never" "$disk" "${down:+  down=$down}")
# --log: for cron. Speaks only when something is wrong. The indexer stops
# writing near 90% disk and nothing else says so.
if [ "${1:-}" = --log ]; then [ "$state" = OK ] || logger -t siem-health -p daemon.warning -- "$line"; exit 0; fi
printf '%s\n' "$line"
[ "$state" = OK ]
