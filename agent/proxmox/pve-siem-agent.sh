#!/bin/sh
# =============================================================================
# pve-siem-agent.sh: the Wazuh agent on a Proxmox host (or another Debian one)
# =============================================================================
#   pve-siem-agent.sh install --manager IP --version V [--name NAME]
#                             [--group proxmox]        asks for the password
#   pve-siem-agent.sh upgrade --version V    never newer than the manager
#   pve-siem-agent.sh status | logs | remove
#
# Wazuh's own package, from Wazuh's repository, its key checked by fingerprint.
# The repository is removed again and the package is held, so `apt upgrade`
# on the host never moves it. Nothing else on the host changes: no guest is
# touched, no service but the agent's starts.
#
# It cannot be told to run commands: remote commands and active response are off,
# so a SIEM that is broken into gets no way to act on the hypervisor.
# =============================================================================
set -eu
KEY_URL="https://packages.wazuh.com/key/GPG-KEY-WAZUH"
KEY_FPR="0DCFCA5547B19D2A6099506096B3EE5F29111145"
RING="${PVE_SIEM_RING:-/usr/share/keyrings/wazuh.gpg}"; LIST="${PVE_SIEM_LIST:-/etc/apt/sources.list.d/wazuh-siem.list}"
OSSEC="${PVE_SIEM_OSSEC:-/var/ossec}"
ok()  { printf '  ok    %s\n' "$*"; }
die() { printf '  FAIL  %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run as root"
command -v apt-get >/dev/null 2>&1 || die "this is for Debian, which Proxmox is built on"

MANAGER=""; NAME="$(hostname)"; TAG=""; GROUP=proxmox; PASSWORD=""
CMD="${1:-}"; [ $# -gt 0 ] && shift
while [ $# -gt 0 ]; do
  case "$1" in
    --manager) MANAGER="${2:-}"; shift 2 ;;
    --name)    NAME="${2:-}"; shift 2 ;;
    --version) TAG="${2:-}"; shift 2 ;;
    --group)   GROUP="${2:-}"; shift 2 ;;
    *) die "unknown option: $1" ;;
  esac
done
_state() { sed -n "s/^status='\(.*\)'/\1/p" "$OSSEC/var/run/wazuh-agentd.state" 2>/dev/null || :; }
_tag()   { case "$TAG" in [0-9]*.[0-9]*.[0-9]*) ;; *) die "--version is required, e.g. 4.14.12: never newer than the manager" ;; esac; }
_name()  { case "$1" in ''|*[!A-Za-z0-9._-]*) die "only letters, digits, dot, underscore and hyphen: '$1'" ;; esac; }

# _package: fetch exactly this version, with the repository there only meanwhile.
_package() {
  K=$(mktemp); trap 'rm -f "$K" "$LIST"' EXIT
  curl -fsSL "$KEY_URL" -o "$K" || die "could not fetch Wazuh's signing key"
  command -v gpg >/dev/null 2>&1 || die "gpg is missing: apt-get install gpg"
  _f=$(gpg --show-keys --with-colons "$K" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
  [ "$_f" = "$KEY_FPR" ] || die "that is not Wazuh's known signing key (${_f:-unreadable})"
  gpg --dearmor < "$K" > "$RING"; chmod 644 "$RING"
  echo "deb [signed-by=$RING] https://packages.wazuh.com/4.x/apt/ stable main" > "$LIST"
  apt-get update -qq -o Dir::Etc::sourcelist="$LIST" -o Dir::Etc::sourceparts=/dev/null -o APT::Get::List-Cleanup=0 || die "Wazuh's repository did not answer"
  apt-mark unhold wazuh-agent >/dev/null 2>&1 || :
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends --allow-downgrades -o Dpkg::Options::=--force-confold "wazuh-agent=${TAG}-1" >/dev/null \
    || die "could not install wazuh-agent ${TAG}"
  apt-mark hold wazuh-agent >/dev/null; rm -f "$K" "$LIST"; trap - EXIT
  ok "wazuh-agent ${TAG} installed and held"
}

do_install() {
  [ -n "$MANAGER" ] || die "--manager is required"; _tag; _name "$NAME"; _name "$GROUP"
  if [ -t 0 ]; then printf '  Enrolment password (not shown): '; stty -echo; IFS= read -r PASSWORD || true; stty echo; echo
  else IFS= read -r PASSWORD || true; fi
  [ -n "$PASSWORD" ] || die "no enrolment password (it is on the SIEM: /root/siem-credentials.txt)"
  for p in 1515 1514; do
    timeout 5 bash -c ": < /dev/tcp/${MANAGER}/${p}" 2>/dev/null || die "cannot reach ${MANAGER}:${p}. This host's address must be in the SIEM's agent
        networks, and allowed by any firewall between them (opnsense/FIREWALL.md)."
  done
  ok "manager reachable on 1514 and 1515"
  _package
  cat > "$OSSEC/etc/ossec.conf" <<CONF
<!-- Written by pve-siem-agent.sh. What is collected comes from the SIEM: the
     group ${GROUP}, /var/ossec/etc/shared/${GROUP}/agent.conf there. -->
<ossec_config>
  <client>
    <server><address>${MANAGER}</address><port>1514</port><protocol>tcp</protocol></server>
    <notify_time>20</notify_time>
    <time-reconnect>60</time-reconnect>
    <auto_restart>yes</auto_restart>
    <enrollment>
      <enabled>yes</enabled>
      <manager_address>${MANAGER}</manager_address>
      <port>1515</port>
      <agent_name>${NAME}</agent_name>
      <groups>${GROUP}</groups>
      <authorization_pass_path>etc/authd.pass</authorization_pass_path>
    </enrollment>
  </client>
  <rootcheck><disabled>yes</disabled></rootcheck>
  <active-response><disabled>yes</disabled></active-response>
</ossec_config>
CONF
  chown root:wazuh "$OSSEC/etc/ossec.conf"; chmod 640 "$OSSEC/etc/ossec.conf"
  (umask 077; printf '%s\n' "$PASSWORD" > "$OSSEC/etc/authd.pass"); chown root:wazuh "$OSSEC/etc/authd.pass"; chmod 640 "$OSSEC/etc/authd.pass"
  systemctl daemon-reload; systemctl enable wazuh-agent >/dev/null 2>&1; systemctl restart wazuh-agent
  i=0; while [ $i -lt 24 ] && [ "$(_state)" != connected ]; do i=$((i+1)); sleep 5; done
  rm -f "$OSSEC/etc/authd.pass"
  [ "$(_state)" = connected ] || { tail -15 "$OSSEC/logs/ossec.log" 2>/dev/null | sed 's/^/    /'; die "state '$(_state)' after two minutes. The SIEM needs release 1.6 for the group ${GROUP}."; }
  ok "connected to ${MANAGER} as ${NAME}, in the group ${GROUP}"
}
case "$CMD" in
  install) do_install ;;
  upgrade) _tag; _package; systemctl restart wazuh-agent; ok "restarted" ;;
  status)  [ "$(_state)" = connected ] && ok "connected" || die "state: '$(_state)'" ;;
  logs)    tail -80 "$OSSEC/logs/ossec.log" ;;
  remove)  systemctl disable --now wazuh-agent >/dev/null 2>&1 || :; apt-mark unhold wazuh-agent >/dev/null 2>&1 || :
           DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq wazuh-agent >/dev/null; rm -rf "$OSSEC" "$RING" "$LIST"
           ok "agent removed. On the SIEM it stays listed as disconnected until you remove it there" ;;
  *) sed -n '5,9p' "$0"; exit 2 ;;
esac
