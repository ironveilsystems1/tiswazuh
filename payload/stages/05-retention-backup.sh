# shellcheck shell=bash
# Retention and backup. Both exist because the default is "grow until the disk
# is full", and a SIEM that fills its own disk stops recording the thing you
# bought it for, at the moment you most need it.

# Index State Management: roll over daily or at 20 GB, delete past 90 days.
# 90 days matches the sizing table the disk was chosen from; changing one
# without the other is how a correctly-sized VM runs out of space.
cat > /root/siem-ism-policy.json <<'JSON'
{"policy":{"description":"SIEM alert retention","default_state":"hot",
"states":[
 {"name":"hot","actions":[{"rollover":{"min_primary_shard_size":"20gb","min_index_age":"1d"}}],
  "transitions":[{"state_name":"delete","conditions":{"min_index_age":"90d"}}]},
 {"name":"delete","actions":[{"delete":{}}],"transitions":[]}],
"ism_template":[{"index_patterns":["wazuh-alerts-*","wazuh-archives-*"],"priority":100}]}}
JSON

_apply_ism() {
  local pw user=admin
  pw=$(awk -F"'" '/indexer_password/ {print $2; exit}' /root/wazuh-install-files/wazuh-passwords.txt 2>/dev/null)
  [ -n "$pw" ] || return 1
  curl -sk -u "${user}:${pw}" -X PUT \
    "https://127.0.0.1:9200/_plugins/_ism/policies/siem-retention" \
    -H 'Content-Type: application/json' -d @/root/siem-ism-policy.json >/dev/null
}
# The indexer may still be settling when this stage runs; retry rather than
# fail the install over a service that is thirty seconds from ready.
for i in 1 2 3 4 5 6; do
  if _apply_ism; then ok "retention policy applied (rollover 20 GB/1 d, delete at 90 d)"; break; fi
  [ "$i" = 6 ] && warn "could not apply the retention policy — run 'siem-retention.sh' once the indexer is up"
  sleep 20
done

# Disk guard. The indexer goes read-only at its flood-stage watermark and the
# dashboard just stops showing new alerts; nothing announces it. This is the
# cheap early warning.
cat > /etc/cron.d/siem-disk-guard <<'CRON'
17 * * * * root df --output=pcent / | tail -1 | tr -dc 0-9 | awk '{if ($1>80) print "SIEM disk at "$1"% — the indexer stops writing near 90%"}' | logger -t siem-disk-guard -p daemon.warning
CRON

cat > /etc/cron.d/siem-backup <<'CRON'
30 2 * * * root /usr/local/bin/siem-backup.sh >/dev/null 2>&1
CRON
ok "disk guard and nightly config backup scheduled"
