#!/usr/bin/env bash
# One line of status. For cron, for the service desk, and for anyone who wants
# to know whether to keep reading.
set -uo pipefail
down=""
for s in wazuh-indexer wazuh-manager wazuh-dashboard filebeat; do
  systemctl is-active --quiet "$s" || down="${down}${down:+,}${s}"
done
agents=$(/var/ossec/bin/agent_control -l 2>/dev/null | grep -c 'Active' || echo 0)
never=$(/var/ossec/bin/agent_control -l 2>/dev/null | grep -c 'Never connected' || echo 0)
disc=$(/var/ossec/bin/agent_control -l 2>/dev/null | grep -c 'Disconnected' || echo 0)
disk=$(df --output=pcent / | tail -1 | tr -dc 0-9)
state=OK
[ -n "$down" ] && state=DEGRADED
[ "${disk:-0}" -gt 80 ] && state=DEGRADED
[ "${disc:-0}" -gt 0 ] && state=DEGRADED
printf '%s  agents active=%s disconnected=%s never=%s  disk=%s%%%s\n' \
  "$state" "$agents" "$disc" "$never" "$disk" "${down:+  down=$down}"
[ "$state" = OK ]
