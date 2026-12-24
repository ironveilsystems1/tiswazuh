# shellcheck shell=bash
# Retention and backup. Both exist because the default is "grow until the disk
# is full", and a SIEM that fills its own disk stops recording the thing you
# bought it for, at the moment you most need it.

# 90 days matches the sizing table the disk was chosen from; changing one
# without the other is how a correctly-sized VM runs out of space.
for i in 1 2 3 4 5 6 7 8 9 10; do
  if /usr/local/bin/siem-retention.sh 90; then ok "alerts are kept 90 days"; break; fi
  [ "$i" = 10 ] && die "could not set the retention policy"
  sleep 20
done

# Disk guard. The indexer goes read-only at its flood-stage watermark and the
# dashboard just stops showing new alerts; nothing announces it. This is the
# cheap early warning.
cat > /etc/cron.d/siem-disk-guard <<'CRON'
17 * * * * root /usr/local/bin/siem-health.sh --log
CRON

cat > /etc/cron.d/siem-backup <<'CRON'
30 2 * * * root /usr/local/bin/siem-backup.sh >/dev/null 2>&1
CRON
ok "disk guard and nightly config backup scheduled"
/usr/local/bin/siem-backup.sh >/dev/null && ok "first config backup made"
