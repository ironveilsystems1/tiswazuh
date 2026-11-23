#!/usr/bin/env bash
# =============================================================================
# siem-enroll.sh — print the exact command to enrol one host
# =============================================================================
#   siem-enroll.sh <agent-name> [group]      default group: wasp
#
# Prints rather than executes. The agent runs on another machine, on another
# VLAN, and a tool that claims to have enrolled a host it cannot reach is worse
# than one that hands you a command.
# =============================================================================
set -euo pipefail
# shellcheck source=/dev/null
. /etc/siem-install/vars.sh

NAME="${1:-}"; GROUP="${2:-wasp}"
[ -n "$NAME" ] || { sed -n '3,6p' "$0"; exit 2; }

case "$NAME" in *[!A-Za-z0-9._-]*)
  echo "Agent name may contain only letters, digits, dot, underscore and hyphen." >&2
  exit 2 ;;
esac

PW=$(cat /var/ossec/etc/authd.pass 2>/dev/null || echo "${AGENT_ENROLL_PASSWORD}")

# The WASP Hive pairs a Wazuh agent to a WASP VM BY NAME. A mismatch is not a
# cosmetic problem: the Hive shows no Wazuh data for that VM, and CIS 8.9/8.10,
# PCI DSS 10.5.1 and HIPAA 164.312(b) fail with nothing explaining why, because
# those controls pass only when the manager reports that agent active. Said
# here, at the point the name is chosen, rather than in a document.
echo "  The agent name must match the WASP node name EXACTLY — the Hive pairs"
echo "  them by name, and a mismatch silently fails three compliance controls."
echo "  On the tenant:  hostname     (or: grep ^VM_NAME /etc/wp-install/vars.sh)"
echo

if /var/ossec/bin/manage_agents -l 2>/dev/null | grep -qw "$NAME"; then
  echo "  NOTE  An agent named '${NAME}' already exists."
  echo "        Re-running the install below replaces its key; its history is kept."
  echo
fi

cat <<EOF
  Enrol ${NAME} into group '${GROUP}'

  ── On an Alpine WASP tenant (podman) ───────────────────────────────────────
    doas ./wasp-siem-agent.sh install \\
      --manager ${SIEM_IP} \\
      --name ${NAME} \\
      --group ${GROUP} \\
      --password '${PW}'

  ── On a Debian or Ubuntu guest (native package) ────────────────────────────
    curl -sO https://packages.wazuh.com/${WAZUH_STREAM}/wazuh-install.sh
    sudo WAZUH_MANAGER='${SIEM_IP}' WAZUH_AGENT_NAME='${NAME}' \\
         WAZUH_AGENT_GROUP='${GROUP}' WAZUH_REGISTRATION_PASSWORD='${PW}' \\
         bash ./wazuh-install.sh -a

  ── Needs to already be true ────────────────────────────────────────────────
    The tenant can reach ${SIEM_IP} on 1514/tcp and 1515/tcp.
    This is NOT HTTP, so WASP's Squid egress proxy does not carry it.
    On the tenant, open it with WASP's own mechanism (it persists to
    /etc/wp-install/egress-extra.nft, which /etc/nftables.nft includes):

      doas wp-hardening.sh egress-allow 1514 tcp
      doas wp-hardening.sh egress-allow 1515 tcp

    Note those open the PORT, not the destination — WASP's egress-allow takes
    no address. Keep the OPNsense rule narrow to ${SIEM_IP} so the tenant can
    still only reach this manager.

    Check from the tenant first:   nc -zv ${SIEM_IP} 1515

  Then confirm here:   /var/ossec/bin/manage_agents -l
EOF
