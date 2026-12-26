#!/usr/bin/env bash
# =============================================================================
# siem-update.sh: bring a running SIEM to a newer release of this repository
# =============================================================================
#   siem-update.sh check  <folder>   what would change; changes nothing
#   siem-update.sh apply  <folder>   tools, rules and agent settings, then a test
#   siem-update.sh rules  <folder>   rules and agent settings only (the installer)
#
# <folder> is this repository, unpacked, or the payload inside it. The Wazuh
# packages, the alerts and the agents' identities are not touched.
#
# The manager restarts once. If the new rules do not load, or one of them does
# not answer its sample line, everything is put back as it was. Agents that lose
# the manager for that minute keep their events and send them afterwards.
# =============================================================================
set -uo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
OSSEC="${SIEM_OSSEC:-/var/ossec}"; BIN="${SIEM_BIN:-/usr/local/bin}"; HOME_DIR="${SIEM_HOME:-/opt/siem}"
VARS="${SIEM_VARS:-/etc/siem-install/vars.sh}"; KEEP="${SIEM_KEEP:-/var/backups/siem-update}"
ok()  { printf '  ok    %s\n' "$*"; }
die() { printf '  FAIL  %s\n' "$*" >&2; exit 1; }
CMD="${1:-}"; SRC="${2:-}"
case "$CMD" in check|apply|rules) ;; *) sed -n '5,7p' "$0"; exit 2 ;; esac
VER=$(sed -n 's/^SIEM_VERSION="\(.*\)"/\1/p' "$SRC/install.sh" 2>/dev/null)
[ -d "$SRC/payload/rules" ] && SRC="$SRC/payload"
[ -d "$SRC/rules" ] && [ -d "$SRC/shared" ] || die "'${SRC}' is not this repository, unpacked"

# from<TAB>to, for every file this repository puts on the SIEM.
_files() {
  local f n
  for f in "$SRC"/rules/*_rules.xml;    do printf '%s\t%s\n' "$f" "$OSSEC/etc/rules/${f##*/}"; done
  for f in "$SRC"/rules/*_decoders.xml; do printf '%s\t%s\n' "$f" "$OSSEC/etc/decoders/${f##*/}"; done
  for f in "$SRC"/shared/*-agent.conf;  do n=${f##*/}; printf '%s\t%s\n' "$f" "$OSSEC/etc/shared/${n%-agent.conf}/agent.conf"; done
  [ "$CMD" = rules ] || for f in "$SRC"/bin/*.sh; do printf '%s\t%s\n' "$f" "$BIN/${f##*/}"; done
}
CHANGES=$(mktemp); trap 'rm -f "$CHANGES"' EXIT
_files | while IFS=$'\t' read -r f t; do cmp -s "$f" "$t" || printf '%s\t%s\n' "$f" "$t"; done > "$CHANGES"
OLD="$OSSEC/etc/decoders/wasp_decoders.xml"     # shipped up to 1.2; it broke JSON events

if [ "$CMD" = check ]; then
  [ -s "$CHANGES" ] || [ -e "$OLD" ] || { ok "nothing to change"; exit 0; }
  while IFS=$'\t' read -r f t; do
    if [ -e "$t" ]; then printf '  change  %s\n' "$t"; diff -u "$t" "$f" | grep -c '^[+-][^+-]' | sed 's/^/            lines: /'
    else printf '  new     %s\n' "$t"; fi
  done < "$CHANGES"
  [ ! -e "$OLD" ] || printf '  remove  %s\n' "$OLD"
  echo "  Nothing was changed. To do it: siem-update.sh apply $2"; exit 0
fi

B="$KEEP/$(date +%Y%m%d-%H%M%S)"; umask 077; mkdir -p "$B" || die "cannot write to $KEEP"
_back() {
  while IFS=$'\t' read -r _ t; do if [ -e "$B$t" ]; then cp -p "$B$t" "$t"; else rm -f "$t"; fi; done < "$CHANGES"
  [ ! -e "$B$OLD" ] || cp -p "$B$OLD" "$OLD"
}
while IFS=$'\t' read -r _ t; do [ ! -e "$t" ] || { mkdir -p "$B${t%/*}"; cp -p "$t" "$B$t"; }; done < "$CHANGES"
[ ! -e "$OLD" ] || { mkdir -p "$B${OLD%/*}"; mv "$OLD" "$B$OLD"; }

while IFS=$'\t' read -r f t; do
  case "$t" in
    "$BIN"/*) install -m 0755 "$f" "$t.new" && mv "$t.new" "$t" ;;      # this file may be the one running
    *) install -d -m 0770 -o wazuh -g wazuh "${t%/*}" 2>/dev/null; install -m 0660 -o wazuh -g wazuh "$f" "$t" ;;
  esac || { _back; die "could not write $t; everything is as it was"; }
done < "$CHANGES"

# Checked before the restart: a rule file Wazuh cannot read keeps the manager
# from starting.
for c in "$SRC"/shared/*-agent.conf; do
  "$OSSEC/bin/verify-agent-conf" -f "$OSSEC/etc/shared/$(basename "$c" -agent.conf)/agent.conf" > "$B/log" 2>&1 \
    || { sed 's/^/    /' "$B/log"; _back; die "$(basename "$c") is not valid; everything is as it was"; }
done
"$OSSEC/bin/wazuh-analysisd" -t > "$B/log" 2>&1 || { tail -20 "$B/log" | sed 's/^/    /'; _back; die "the rules are not valid; everything is as it was"; }
ok "rules and agent settings are valid"
systemctl restart wazuh-manager && bash "$SRC/bin/siem-rules-test.sh" || {
  _back; systemctl restart wazuh-manager
  die "a rule does not answer as it should. The old rules are back and the manager is running on them"; }
if [ "$CMD" = apply ]; then
  [ "$SRC" = "$HOME_DIR" ] || { mkdir -p "$HOME_DIR"; cp -a "$SRC/." "$HOME_DIR/"; }
  [ -z "$VER" ] || [ ! -f "$VARS" ] || sed -i "s/^SIEM_VERSION=.*/SIEM_VERSION=$VER/" "$VARS"
  ok "this SIEM is on ${VER:-the new release}. What it replaced: $B"
fi
exit 0
