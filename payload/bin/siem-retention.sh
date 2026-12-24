#!/usr/bin/env bash
# siem-retention.sh [days]: delete alert indices older than this (default 90),
# and check that the indexer really has taken the policy on.
#
# 1.1 also asked for a rollover. Wazuh starts a new index each day by name, so
# a rollover fails on every one of them, and an index stuck on a failed step is
# never deleted. The policy looked installed and the disk filled.
set -euo pipefail
DAYS=${1:-90}
case "$DAYS" in ''|*[!0-9]*) echo "days must be a number" >&2; exit 2 ;; esac
pw=$(awk -F"'" '/indexer_password/ {print $2; exit}' /root/wazuh-install-files/wazuh-passwords.txt 2>/dev/null)
[ -n "$pw" ] || { echo "cannot read the indexer password" >&2; exit 1; }
api() { printf 'user = "admin:%s"\n' "$pw" | curl -sk -K - -H 'Content-Type: application/json' "$@"; }
U=https://127.0.0.1:9200/_plugins/_ism
POL='{"policy":{"description":"SIEM alert retention","default_state":"keep","states":[
 {"name":"keep","actions":[],"transitions":[{"state_name":"delete","conditions":{"min_index_age":"'$DAYS'd"}}]},
 {"name":"delete","actions":[{"delete":{}}],"transitions":[]}],
 "ism_template":[{"index_patterns":["wazuh-alerts-*","wazuh-archives-*","wazuh-monitoring-*","wazuh-statistics-*"],"priority":100}]}}'
cur=$(api "$U/policies/siem-retention" | jq -r 'select(._seq_no!=null) | "?if_seq_no=\(._seq_no)&if_primary_term=\(._primary_term)"' 2>/dev/null || true)
r=$(api -X PUT "$U/policies/siem-retention${cur}" -d "$POL")
[ "$(printf '%s' "$r" | jq -r '._id // empty')" = siem-retention ] || { printf 'the indexer refused the policy: %s\n' "$r" >&2; exit 1; }
# The template covers new indices. Attach it to those that exist already.
for p in wazuh-alerts-\* wazuh-monitoring-\* wazuh-statistics-\*; do api -X POST "$U/add/$p" -d '{"policy_id":"siem-retention"}' >/dev/null || true; done
echo "retention: ${DAYS} days"
