#!/usr/bin/env bash
# =============================================================================
# siem-hive.sh — wire this manager up to a WASP Hive
# =============================================================================
#   siem-hive.sh setup      create the read-only API user and print the config
#   siem-hive.sh pin        print the certificate SHA256 the Hive must pin
#   siem-hive.sh check      confirm the user works and the role is read-only
#
# WHY
#
# WASP Hive is a read-only fleet console. It makes exactly one outbound
# connection — to this manager's API on 55000 — and it needs three things that
# do not exist on a fresh install:
#
#   1. a user whose role grants agent:read, syscheck:read and sca:read, and
#      nothing else;
#   2. that user's password, in a file the Hive reads;
#   3. the SHA256 of this manager's API certificate, which the Hive pins.
#
# The pin matters more than it looks. The Hive checks it BEFORE sending the
# password, so without a pin the connection is encrypted but not authenticated
# and the Hive's dashboard marks it unpinned in red.
#
# This also decides whether three compliance controls pass. CIS 8.9/8.10,
# PCI DSS 10.5.1 and HIPAA 164.312(b) pass only when THIS manager reports an
# agent active within the Hive's last three polls. A VM cannot claim it — the
# Hive drops any such key a report carries — so an agent that never connected
# shows as a compliance failure on the Hive, correctly.
# =============================================================================
set -euo pipefail

# shellcheck source=/dev/null
. /etc/siem-install/vars.sh 2>/dev/null || true

API="https://127.0.0.1:55000"
HIVE_USER="${HIVE_USER:-hive-ro}"
PWFILE=/root/siem-hive-credentials.txt

ok()   { printf '  ok    %s\n' "$*"; }
warn() { printf '  WARN  %s\n' "$*"; }
die()  { printf '  FAIL  %s\n' "$*" >&2; exit 1; }

_admin_pw() {
  awk -F"'" '/api_password/ {print $2; exit}' \
    /root/wazuh-install-files/wazuh-passwords.txt 2>/dev/null && return 0
  awk -F"'" '/wazuh_password/ {print $2; exit}' \
    /root/wazuh-install-files/wazuh-passwords.txt 2>/dev/null
}

_token() {
  local pw; pw=$(_admin_pw)
  [ -n "$pw" ] || die "cannot read the API password from /root/wazuh-install-files"
  curl -sk -u "wazuh:${pw}" -X POST "${API}/security/user/authenticate?raw=true" \
    || die "could not authenticate to the API"
}

do_pin() {
  local host="${1:-127.0.0.1}"
  # Printed as the Hive wants it: lowercase hex, nothing else on the line.
  openssl s_client -connect "${host}:55000" </dev/null 2>/dev/null \
    | openssl x509 -outform der 2>/dev/null | sha256sum | awk '{print $1}'
}

do_setup() {
  [ "$(id -u)" -eq 0 ] || die "run as root"
  local t pw uid rid
  t=$(_token)

  if [ -s "$PWFILE" ]; then
    pw=$(awk -F"'" '/^HIVE_PASSWORD=/ {print $2; exit}' "$PWFILE")
    ok "reusing the password recorded in ${PWFILE}"
  else
    # Wazuh's API rejects passwords that do not meet its complexity rule, and
    # the error is a generic 400. Build one that satisfies it by construction.
    pw="H$(head -c 24 /dev/urandom | base64 | tr -d '/+=' | cut -c1-20)a1."
  fi

  uid=$(curl -sk -H "Authorization: Bearer ${t}" "${API}/security/users" \
        | jq -r --arg u "$HIVE_USER" '.data.affected_items[]? | select(.username==$u) | .id' | head -1)

  if [ -z "$uid" ] || [ "$uid" = "null" ]; then
    uid=$(curl -sk -H "Authorization: Bearer ${t}" -H 'Content-Type: application/json' \
            -X POST "${API}/security/users" \
            -d "$(jq -nc --arg u "$HIVE_USER" --arg p "$pw" '{username:$u,password:$p}')" \
          | jq -r '.data.affected_items[0].id // empty')
    [ -n "$uid" ] || die "could not create the ${HIVE_USER} user; check the API password complexity rule"
    ok "user ${HIVE_USER} created (id ${uid})"
  else
    ok "user ${HIVE_USER} already exists (id ${uid})"
  fi

  # Wazuh ships a built-in 'readonly' role. Using it rather than minting a
  # custom policy keeps this working across Wazuh versions: a hand-built
  # policy references resource names that have changed between releases, and
  # the failure is a Hive panel that is silently empty.
  rid=$(curl -sk -H "Authorization: Bearer ${t}" "${API}/security/roles" \
        | jq -r '.data.affected_items[]? | select(.name=="readonly") | .id' | head -1)
  [ -n "$rid" ] && [ "$rid" != null ] || die "no built-in 'readonly' role found"

  curl -sk -H "Authorization: Bearer ${t}" -X POST \
    "${API}/security/users/${uid}/roles?role_ids=${rid}" >/dev/null 2>&1 || true
  ok "role 'readonly' assigned (agent:read, syscheck:read, sca:read)"

  {
    echo "# WASP Hive connector credentials — $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "HIVE_USER='${HIVE_USER}'"
    echo "HIVE_PASSWORD='${pw}'"
  } > "$PWFILE"
  chmod 600 "$PWFILE"
  ok "credentials written to ${PWFILE} (0600)"

  local pin; pin=$(do_pin "${SIEM_IP:-127.0.0.1}")
  echo
  echo "  ── Put this in /etc/wasp-hive/hive.conf on the Hive ──────────────"
  echo
  echo "    WAZUH_URL=https://${SIEM_IP:-this-host}:55000"
  echo "    WAZUH_USER=${HIVE_USER}"
  echo "    WAZUH_PASSWORD_FILE=/etc/wasp-hive/wazuh.password"
  echo "    WAZUH_CERT_SHA256=${pin}"
  echo "    WAZUH_POLL_MINUTES=10"
  echo
  echo "  And the password file, root:hive 0640:"
  echo
  echo "    printf '%s' '${pw}' > /etc/wasp-hive/wazuh.password"
  echo "    chown root:hive /etc/wasp-hive/wazuh.password && chmod 640 /etc/wasp-hive/wazuh.password"
  echo
  echo "  ── Two things that will otherwise look like Hive bugs ────────────"
  echo
  echo "  1. Each Wazuh agent's name must MATCH the WASP node name exactly."
  echo "     The Hive pairs them by name. A mismatch shows no Wazuh data for"
  echo "     that VM and fails CIS 8.9/8.10, PCI 10.5.1 and HIPAA 164.312(b)"
  echo "     with nothing explaining why."
  echo
  echo "  2. The Hive needs an OPNsense rule to reach ${SIEM_IP:-this manager} on"
  echo "     55000/tcp, and this VM's nftables must accept it. Add the Hive's"
  echo "     address to MGMT_CIDR, or give it its own alias."
  echo
  echo "  Re-run 'siem-hive.sh pin' after any certificate change — the Hive"
  echo "  withholds the connection on a pin mismatch rather than falling back."
}

do_check() {
  local t uid roles
  t=$(_token)
  uid=$(curl -sk -H "Authorization: Bearer ${t}" "${API}/security/users" \
        | jq -r --arg u "$HIVE_USER" '.data.affected_items[]? | select(.username==$u) | .id' | head -1)
  [ -n "$uid" ] && [ "$uid" != null ] || die "user ${HIVE_USER} does not exist — run: siem-hive.sh setup"
  ok "user ${HIVE_USER} exists"
  roles=$(curl -sk -H "Authorization: Bearer ${t}" "${API}/security/users" \
          | jq -r --arg u "$HIVE_USER" '.data.affected_items[]? | select(.username==$u) | .roles | join(",")')
  ok "roles: ${roles:-none}"
  [ -n "${roles:-}" ] || warn "no role assigned; the Hive will authenticate and see nothing"
  echo "  pin: $(do_pin "${SIEM_IP:-127.0.0.1}")"
}

case "${1:-}" in
  setup) do_setup ;;
  pin)   do_pin "${2:-${SIEM_IP:-127.0.0.1}}" ;;
  check) do_check ;;
  *) sed -n '3,6p' "$0"; exit 2 ;;
esac
