#!/usr/bin/env bash
# =============================================================================
# install-siem.sh — first-boot orchestrator, runs once on the guest
# =============================================================================
# Invoked by siem-firstboot.service. Stages are numbered files in stages/ and
# run in order; each is idempotent so a failed run can be re-run rather than
# unpicked. A stage that fails stops the run and leaves the unit enabled, so a
# reboot retries instead of booting into a half-installed SIEM that reports
# nothing and looks healthy.
# =============================================================================
set -euo pipefail

SIEM_DIR=/opt/siem
STATE_DIR=/var/lib/siem
LOG=/var/log/siem-install.log

# shellcheck source=/dev/null
. /etc/siem-install/vars.sh

mkdir -p "$STATE_DIR"
chmod 600 "$LOG" 2>/dev/null || true

hdr()  { printf '\n══ %s ══ %s\n' "$1" "$(date -u +%H:%M:%S)"; }
ok()   { printf '  ok    %s\n' "$1"; }
warn() { printf '  WARN  %s\n' "$1"; }
die()  { printf '  FAIL  %s\n' "$1" >&2; exit 1; }
export -f hdr ok warn die

printf '\n'
printf '=========================================================\n'
printf '  SIEM first-boot install — build %s\n' "$SIEM_VERSION"
printf '  %s\n' "$SIEM_VERSION_NOTE"
printf '  started %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
printf '=========================================================\n'

[ "${UNVERIFIED_IMAGE:-0}" = "1" ] && \
  warn "The base image was NOT checksum-verified at build time."

for stage in "${SIEM_DIR}"/stages/[0-9][0-9]-*.sh; do
  name=$(basename "$stage" .sh)
  marker="${STATE_DIR}/.stage-${name}"
  if [ -f "$marker" ]; then
    printf '  skip  %s (already done)\n' "$name"
    continue
  fi
  hdr "$name"
  # Not `if ( ...; . "$stage" )`: bash ignores `set -e` inside a condition, so a
  # step that failed was passed over and the stage was marked done (1.1).
  set +e
  # shellcheck source=/dev/null
  ( set -euo pipefail; . "$stage" )
  rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    touch "$marker"
  else
    printf '\n  Stage %s FAILED. Nothing after it has run.\n' "$name" >&2
    printf '  The unit stays enabled, so a reboot retries from here.\n' >&2
    printf '  Log: %s\n' "$LOG" >&2
    exit 1
  fi
done

touch "${STATE_DIR}/.installed"
systemctl disable siem-firstboot.service >/dev/null 2>&1 || true

printf '\n'
printf '=========================================================\n'
printf '  Install complete — %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
printf '=========================================================\n'
printf '  Credentials : /root/siem-credentials.txt\n'
printf '  Validate    : siem-validate.sh\n'
printf '  Enrol a VM  : siem-enroll.sh <tenant-name>\n'
printf '  Dashboard   : https://%s  (via the reverse proxy at %s)\n' "$SIEM_FQDN" "$PROXY_IP"
printf '\n'
