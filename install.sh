#!/usr/bin/env bash
# =============================================================================
# install.sh — build a branded single-node Wazuh SIEM as a Proxmox VM
# =============================================================================
#   ./install.sh                     interactive
#   ./install.sh --plan              print the plan and stop, writes nothing
#   ./install.sh --answers f.env     replay a previous run
#   ./install.sh --yes               skip the confirmation (fleet / CI)
#
# Runs on the Proxmox node, as root. Builds the VM offline: the payload is
# injected into the disk image before first boot rather than pushed over SSH
# afterwards. That removes the firewall from the critical path — the SIEM comes
# up fully configured even if MGMT cannot yet reach the service VLAN, which on
# a segmented site is the normal state when you are standing one up.
# =============================================================================
set -euo pipefail

# ONE version. Printed by the installer, written to /etc/siem-install/vars.sh on
# the guest, and reported by siem-validate.sh. A diagnostic that cannot say
# which build produced it cannot be reasoned about: WASP learned that the
# expensive way, with two VMs of different vintages and the same symptom.
SIEM_RELEASE="1.6"
SIEM_VERSION="1.6"
SIEM_VERSION_NOTE="The Proxmox host and the firewall report too, and a running SIEM can be updated"

# Wazuh major stream. The installer pins the stream, not the patch: Wazuh's
# own install script resolves the newest patch within it, and pinning a patch
# here means the tree goes stale silently the first time they ship a fix.
#
# Not 5.0 (15 December 2026): it does not load 4.x rules and decoders, renames
# its folders and has no in-place upgrade. Every rule here would be silent.
WAZUH_STREAM="4.14"

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export REPO_DIR SIEM_RELEASE SIEM_VERSION SIEM_VERSION_NOTE WAZUH_STREAM

PLAN_ONLY=0
ASSUME_YES=0
ANSWERS=""

while [ $# -gt 0 ]; do
  case "$1" in
    --plan)    PLAN_ONLY=1 ;;
    --yes|-y)  ASSUME_YES=1 ;;
    --answers) ANSWERS="${2:-}"; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
export PLAN_ONLY ASSUME_YES ANSWERS

# ── output helpers ───────────────────────────────────────────────────────────
if [ -t 1 ]; then
  RD=$'\e[31m'; GN=$'\e[32m'; YW=$'\e[33m'; BL=$'\e[36m'; BD=$'\e[1m'; CL=$'\e[0m'
else
  RD=""; GN=""; YW=""; BL=""; BD=""; CL=""
fi
msg_hdr()  { printf '\n%s── %s %s\n' "$BD" "$1" "$CL"; }
msg_ok()   { printf '  %s✔%s  %s\n' "$GN" "$CL" "$1"; }
msg_warn() { printf '  %s⚠%s  %s\n' "$YW" "$CL" "$1"; }
msg_note() { printf '     %s\n' "$1"; }
msg_err()  { printf '  %s✘%s  %s\n' "$RD" "$CL" "$1" >&2; exit 1; }
export -f msg_hdr msg_ok msg_warn msg_note msg_err 2>/dev/null || true

printf '%s\n' "$BD"
cat <<'BANNER'
   ┌──────────────────────────────────────────────┐
   │   Wazuh SIEM — Proxmox VM builder            │
   └──────────────────────────────────────────────┘
BANNER
printf '%s   build %s — %s\n%s' "$YW" "$SIEM_VERSION" "$SIEM_VERSION_NOTE" "$CL"

for stage in \
  00-preflight \
  01-interactive-setup \
  02-image-and-disk \
  03-dynamic-configs \
  04-payload-inject \
  05-vm-create-and-start
do
  # shellcheck source=/dev/null
  . "${REPO_DIR}/lib/${stage}.sh"
done

msg_hdr "Done"
msg_ok "VM ${VMID} (${VM_NAME}) created and starting"
msg_note "First boot installs Wazuh ${WAZUH_STREAM} and applies branding."
msg_note "That takes 10–20 minutes and the dashboard is not up until it finishes."
echo
msg_note "Watch it:      qm terminal ${VMID}      (or the console in the web UI)"
msg_note "Then, on the VM:"
msg_note "  siem-validate.sh          end-to-end check"
msg_note "  cat /root/siem-credentials.txt"
msg_note "  siem-enroll.sh <tenant>   enrolment command for a WASP VM"
echo
msg_note "Publish the dashboard by adding a proxy host on NPMplus:"
msg_note "  ${SIEM_FQDN}  ->  https://${SIEM_IP}:443"
msg_note "and an Unbound host override for ${SIEM_FQDN} -> ${PROXY_IP}."
echo
