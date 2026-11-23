#!/usr/bin/env bash
# Re-apply the index retention policy. Separate from the install stage because
# the indexer is sometimes still settling when that stage runs, and because
# changing retention later should not mean editing a stage file.
set -euo pipefail
POL=${1:-/root/siem-ism-policy.json}
[ -s "$POL" ] || { echo "no policy file at ${POL}" >&2; exit 1; }
pw=$(awk -F"'" '/indexer_password/ {print $2; exit}' /root/wazuh-install-files/wazuh-passwords.txt 2>/dev/null)
[ -n "$pw" ] || { echo "cannot read the indexer password from /root/wazuh-install-files" >&2; exit 1; }
curl -sk -u "admin:${pw}" -X PUT \
  "https://127.0.0.1:9200/_plugins/_ism/policies/siem-retention" \
  -H 'Content-Type: application/json' -d @"$POL" | jq -r '.["_id"] // .error.reason'
