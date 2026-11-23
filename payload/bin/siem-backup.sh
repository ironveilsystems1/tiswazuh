#!/usr/bin/env bash
# Config, rules, decoders and agent keys. Not the indexed alerts: those are
# large, reconstructible from the agents' own logs for the recent past, and
# backing them up here would fill the disk this is meant to protect.
#
# agent keys ARE included, and they are the reason this file is 0600 — with
# client.keys an attacker can impersonate any enrolled tenant.
set -euo pipefail
DEST=${1:-/var/backups/siem}
mkdir -p "$DEST"
stamp=$(date -u +%Y%m%d-%H%M%S)
out="${DEST}/siem-config-${stamp}.tar.gz"
tar czf "$out" \
  -C / \
  var/ossec/etc/ossec.conf \
  var/ossec/etc/rules \
  var/ossec/etc/decoders \
  var/ossec/etc/shared \
  var/ossec/etc/client.keys \
  etc/wazuh-dashboard/opensearch_dashboards.yml \
  etc/siem-install \
  etc/nftables.conf 2>/dev/null
chmod 600 "$out"
# Keep 14. Unbounded retention on a path nobody watches is how a backup job
# becomes the reason the disk filled.
ls -1t "${DEST}"/siem-config-*.tar.gz 2>/dev/null | tail -n +15 | xargs -r rm -f
echo "$out"
