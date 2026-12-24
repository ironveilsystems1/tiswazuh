#!/usr/bin/env bash
# =============================================================================
# siem-validate.sh — does this SIEM actually work, end to end
# =============================================================================
# Checks outcomes, not intentions. "The config says branding is on" and "the
# dashboard serves the logo" are different claims, and only the second one is
# worth anything. Every check prints how to fix what it found.
#
#   siem-validate.sh                 everything
#   siem-validate.sh --section web   one area
#   sections: services ports indexer agents rules branding retention backup
# =============================================================================
set -uo pipefail

# shellcheck source=/dev/null
. /etc/siem-install/vars.sh 2>/dev/null || true

PASS=0; WARN=0; FAIL=0; FIXES=""
if [ -t 1 ]; then GN=$'\e[32m'; YW=$'\e[33m'; RD=$'\e[31m'; BD=$'\e[1m'; CL=$'\e[0m'
else GN=""; YW=""; RD=""; BD=""; CL=""; fi

hdr()  { printf '\n%s── %s %s\n' "$BD" "$1" "$CL"; }
pass() { PASS=$((PASS+1)); printf '  %s✔%s  %s\n' "$GN" "$CL" "$1"; }
warn() { WARN=$((WARN+1)); printf '  %s!%s  %s\n' "$YW" "$CL" "$1"
         [ $# -gt 1 ] && printf '     %s\n' "$2"
         [ $# -gt 2 ] && FIXES="${FIXES}[WARN] $1\n       $3\n"; }
fail() { FAIL=$((FAIL+1)); printf '  %s✘%s  %s\n' "$RD" "$CL" "$1"
         [ $# -gt 1 ] && printf '     %s\n' "$2"
         [ $# -gt 2 ] && FIXES="${FIXES}[FAIL] $1\n       $3\n"; }

SECTION="${2:-all}"
[ "${1:-}" = "--section" ] || SECTION=all
want() { [ "$SECTION" = all ] || [ "$SECTION" = "$1" ]; }

printf '%s\n' "$BD"
printf '═══════════════════════════════════════════════════════════\n'
printf '  SIEM validation — %s   build=%s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "${SIEM_VERSION:-unknown}"
printf '  %s\n' "${SIEM_VERSION_NOTE:-}"
printf '═══════════════════════════════════════════════════════════%s\n' "$CL"

[ "${UNVERIFIED_IMAGE:-0}" = "1" ] && \
  warn "The base image was not checksum-verified at build time" \
       "Recorded at build; it cannot be verified after the fact." \
       "Rebuild from a verified image if this VM is client-facing."

# ── services ─────────────────────────────────────────────────────────────────
if want services; then
  hdr "Services"
  for s in wazuh-indexer wazuh-manager wazuh-dashboard filebeat nftables; do
    if systemctl is-active --quiet "$s"; then pass "${s} is running"
    else fail "${s} is not running" \
              "$(systemctl is-failed "$s" 2>/dev/null)" \
              "systemctl status ${s} ; journalctl -u ${s} -n 50"; fi
  done
fi

# ── ports ────────────────────────────────────────────────────────────────────
# The indexer binding beyond localhost is the one that matters. It holds every
# alert, it authenticates with a password the installer generated, and nothing
# outside this host has any reason to reach it.
if want ports; then
  hdr "Listeners"
  _listen() { ss -ltnH 2>/dev/null | awk '{print $4}'; }
  for p in 1514 1515 443 55000; do
    if _listen | grep -qE "(^|:)${p}\$"; then pass "listening on ${p}"
    else fail "nothing listening on ${p}" "" "systemctl status wazuh-manager wazuh-dashboard"; fi
  done
  if _listen | grep -qE '^(0\.0\.0\.0|\[::\]):9200$'; then
    fail "the indexer is listening on all interfaces" \
         "9200 carries every alert and should never leave this host." \
         "Set network.host: 127.0.0.1 in /etc/wazuh-indexer/opensearch.yml and restart it."
  else
    pass "indexer is not exposed beyond localhost"
  fi
fi

# ── indexer ──────────────────────────────────────────────────────────────────
if want indexer; then
  hdr "Indexer"
  _pw=$(awk -F"'" '/indexer_password/ {print $2; exit}' /root/wazuh-install-files/wazuh-passwords.txt 2>/dev/null)
  if [ -z "$_pw" ]; then
    warn "cannot read the indexer password" "" "Look in /root/siem-credentials.txt"
  else
    _h=$(curl -sk -u "admin:${_pw}" "https://127.0.0.1:9200/_cluster/health" 2>/dev/null)
    _st=$(printf '%s' "$_h" | jq -r '.status // "unreachable"' 2>/dev/null)
    case "$_st" in
      green)  pass "cluster health green" ;;
      yellow) pass "cluster health yellow (expected on a single node — replicas have nowhere to go)" ;;
      red)    fail "cluster health RED" "Shards are unassigned; alerts are being lost." \
                   "curl -sk -u admin:<pw> https://127.0.0.1:9200/_cat/shards?v" ;;
      *)      fail "indexer is not answering" "" "systemctl status wazuh-indexer; journalctl -u wazuh-indexer -n 50" ;;
    esac
    _n=$(curl -sk -u "admin:${_pw}" "https://127.0.0.1:9200/wazuh-alerts-*/_count" 2>/dev/null | jq -r '.count // 0' 2>/dev/null)
    if [ "${_n:-0}" -gt 0 ]; then pass "${_n} alert(s) indexed"
    else warn "no alerts indexed yet" "Normal on a fresh install with no agents." \
              "Enrol one: siem-enroll.sh <name>"; fi
  fi
  _disk=$(df --output=pcent / | tail -1 | tr -dc 0-9)
  if [ "${_disk:-0}" -ge 85 ]; then
    fail "disk at ${_disk}%" "The indexer goes read-only near 90% and stops recording, quietly." \
         "siem-retention.sh, or grow the disk: qm resize <vmid> scsi0 +20G"
  elif [ "${_disk:-0}" -ge 70 ]; then
    warn "disk at ${_disk}%" "" "Watch it; the indexer stops writing near 90%."
  else pass "disk at ${_disk}%"; fi
fi

# ── agents ───────────────────────────────────────────────────────────────────
if want agents; then
  hdr "Agents"
  _l=$(/var/ossec/bin/agent_control -l 2>/dev/null | grep -v 'ID: 000')
  _a=$(printf '%s' "$_l" | grep -c 'Active')
  _d=$(printf '%s' "$_l" | grep -c 'Disconnected')
  _n=$(printf '%s' "$_l" | grep -c 'Never connected')
  [ "$_a" -gt 0 ] && pass "${_a} agent(s) active" || warn "no agents are active" \
      "Nothing is being monitored yet." "siem-enroll.sh <name>"
  [ "$_d" -gt 0 ] && fail "${_d} agent(s) disconnected" \
      "A disconnected agent is a host you have stopped watching, and nothing else will say so." \
      "/var/ossec/bin/agent_control -l ; check 1514/tcp from that host"
  [ "$_n" -gt 0 ] && warn "${_n} agent(s) registered but never connected" \
      "Usually a firewall rule for 1514/tcp, not an agent fault." \
      "From the agent host: nc -zv ${SIEM_IP:-this-host} 1514"
  if [ -s /var/ossec/etc/authd.pass ]; then pass "enrolment requires a password"
  else fail "authd has no password" \
            "Any host that can reach 1515 can enrol itself." \
            "Re-run stage 03, or write /var/ossec/etc/authd.pass (0640 root:wazuh)"; fi
fi

# ── rules ────────────────────────────────────────────────────────────────────
if want rules; then
  hdr "WASP rules"
  if out=$(/usr/local/bin/siem-rules-test.sh 2>&1); then pass "$(printf '%s\n' "$out" | grep -c '  ok') sample lines each raise the right alert"
  else printf '%s\n' "$out" | grep FAIL; fail "a WASP rule does not match" "" "siem-rules-test.sh"; fi
fi

# ── branding ─────────────────────────────────────────────────────────────────
# Delegated to siem-brand.sh so the check and the fix are the same code. A
# validator with its own copy of the logic eventually disagrees with the tool.
if want branding; then
  hdr "Branding"
  if out=$(/usr/local/bin/siem-brand.sh status 2>&1); then
    printf '%s\n' "$out" | sed 's/^  ok    /  '"$GN"'✔'"$CL"'  /'
    PASS=$((PASS+1))
  else
    printf '%s\n' "$out" | sed 's/^  FAIL  /  '"$RD"'✘'"$CL"'  /'
    fail "branding is not fully applied" \
         "A Wazuh upgrade replaces opensearch_dashboards.yml and the asset directory." \
         "siem-brand.sh apply"
  fi
fi

# ── retention ────────────────────────────────────────────────────────────────
if want retention; then
  hdr "Retention"
  _pw=${_pw:-$(awk -F"'" '/indexer_password/ {print $2; exit}' /root/wazuh-install-files/wazuh-passwords.txt 2>/dev/null)}
  if [ -n "${_pw:-}" ] && curl -sk -u "admin:${_pw}" \
       "https://127.0.0.1:9200/_plugins/_ism/policies/siem-retention" 2>/dev/null | grep -q siem-retention; then
    _ism=$(curl -sk -u "admin:${_pw}" "https://127.0.0.1:9200/_plugins/_ism/explain/wazuh-alerts-*" 2>/dev/null)
    _un=$(printf '%s' "$_ism" | jq '[to_entries[]|select(.key|startswith("wazuh-alerts"))|.value|select(.policy_id==null and .["index.plugins.index_state_management.policy_id"]==null)]|length' 2>/dev/null)
    _ff=$(printf '%s' "$_ism" | jq '[.. | objects | select(.failed==true)]|length' 2>/dev/null)
    if [ "${_un:-1}" = 0 ] && [ "${_ff:-1}" = 0 ]; then pass "retention policy present and followed by every alert index"
    else fail "retention: ${_un:-?} alert index(es) without the policy, ${_ff:-?} failing" "They would never be deleted." "siem-retention.sh"; fi
  else
    fail "no index retention policy" \
         "Indices grow until the disk fills, and then the indexer stops writing." \
         "siem-retention.sh"
  fi
fi

# ── backup ───────────────────────────────────────────────────────────────────
if want backup; then
  hdr "Backup"
  [ -f /etc/cron.d/siem-backup ] && pass "nightly config backup scheduled" \
    || warn "no backup cron entry" "" "Restore /etc/cron.d/siem-backup from the payload"
  _b=$(ls -1t /var/backups/siem/siem-config-*.tar.gz 2>/dev/null | head -1)
  if [ -n "$_b" ]; then
    if gzip -t "$_b" 2>/dev/null; then pass "newest backup passes an integrity check"
    else fail "newest backup is corrupt" "$_b" "siem-backup.sh"; fi
  else
    warn "no backup has run yet" "" "siem-backup.sh"
  fi
fi

printf '\n%s═══════════════════════════════════════════════════════════\n' "$BD"
printf '  Passed: %s   Warnings: %s   Failed: %s\n' "$PASS" "$WARN" "$FAIL"
printf '═══════════════════════════════════════════════════════════%s\n' "$CL"
if [ -n "$FIXES" ]; then
  printf '\n  HOW TO FIX WHAT WAS FLAGGED\n  ─────────────────────────────────────────────────────────\n\n'
  printf '%b' "$FIXES"
fi
[ "$FAIL" -eq 0 ] || { printf '\n  Result: FAILED — %s issue(s) need attention.\n\n' "$FAIL"; exit 1; }
printf '\n  Result: OK\n\n'
