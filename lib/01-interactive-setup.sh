# shellcheck shell=bash
# =============================================================================
# 01-interactive-setup — collect, validate, then show the plan
# =============================================================================
msg_hdr "Configuration"

if [ -n "$ANSWERS" ]; then
  [ -r "$ANSWERS" ] || msg_err "Cannot read answers file: ${ANSWERS}"
  # shellcheck source=/dev/null
  . "$ANSWERS"
  msg_ok "Answers loaded from ${ANSWERS}"
fi

_ask() {  # _ask VAR "prompt" "default"
  local var="$1" prompt="$2" def="$3" cur ans
  eval "cur=\${$var:-}"
  if [ -n "$cur" ]; then printf '  %-34s %s\n' "$prompt" "$cur"; return; fi
  if [ "$ASSUME_YES" = 1 ] || [ ! -t 0 ]; then
    eval "$var=\$def"; printf '  %-34s %s\n' "$prompt" "$def"; return
  fi
  printf '  %-34s [%s] ' "$prompt" "$def"
  IFS= read -r ans || true
  eval "$var=\${ans:-\$def}"
}

_is_ip() { case "$1" in *[!0-9.]*|"") return 1 ;; esac
  local o=0; IFS=. read -r a b c d <<EOF
$1
EOF
  for v in "$a" "$b" "$c" "$d"; do [ -n "$v" ] || return 1; [ "$v" -le 255 ] 2>/dev/null || return 1; o=$((o+1)); done
  [ "$o" -eq 4 ]; }

# ── identity ─────────────────────────────────────────────────────────────────
_next_vmid=$(pvesh get /cluster/nextid 2>/dev/null || echo 400)
_ask VMID      "VM ID"                      "$_next_vmid"
_ask VM_NAME   "VM name"                    "siem"
_ask TIMEZONE  "Timezone"                   "America/Chicago"

# ── resources ────────────────────────────────────────────────────────────────
# Defaults are Wazuh's smallest documented single-node tier, plus headroom on
# disk. The floor below is not Wazuh's — it is the point past which the indexer
# stops failing loudly and starts failing by losing shards, which looks like a
# gap in your alert history rather than an outage.
_ask CORES     "vCPU"                       "4"
_ask MEMORY_MB "RAM (MiB)"                  "8192"
_ask DISK_GB   "Disk (GB)"                  "80"
[ "${CORES:-0}"     -ge 2    ] 2>/dev/null || msg_err "2 vCPU is the floor; the indexer needs more than one core to stay responsive."
[ "${MEMORY_MB:-0}" -ge 4096 ] 2>/dev/null || msg_err "4096 MiB is the floor; below it the indexer cannot reserve its heap."
[ "${DISK_GB:-0}"   -ge 40   ] 2>/dev/null || msg_err "40 GB is the floor; Wazuh documents 50 GB for 90 days at the smallest tier."
if [ "$MEMORY_MB" -lt 8192 ]; then
  msg_warn "Below Wazuh's recommended 8192 MiB. Workable for a handful of agents; expect to revisit it."
fi
if [ $(( ALLOC_MB + MEMORY_MB )) -gt $(( HOST_MEM_MB - 2048 )) ]; then
  msg_warn "This takes the node to $(( ALLOC_MB + MEMORY_MB )) MiB allocated of ${HOST_MEM_MB} MiB."
  msg_note "Overcommit is your call; the indexer is the guest that will notice first."
fi

# ── storage and network ──────────────────────────────────────────────────────
_default_store=$(pvesm status -content images 2>/dev/null | awk 'NR==2{print $1}')
_ask STORAGE   "Storage"                    "${_default_store:-local-lvm}"
pvesm status -storage "$STORAGE" >/dev/null 2>&1 || msg_err "Storage '${STORAGE}' does not exist. 'pvesm status' lists them."

_ask BRIDGE    "Bridge"                     "vmbr1"
ip link show "$BRIDGE" >/dev/null 2>&1 || msg_err "Bridge '${BRIDGE}' does not exist."
_ask VLAN      "VLAN tag (SVCS)"            "40"
_ask SIEM_IP   "SIEM address"               "10.20.40.40"
_ask SIEM_CIDR "Prefix length"              "24"
_ask SIEM_GW   "Gateway"                    "10.20.40.1"
_ask SIEM_DNS  "DNS resolver"               "10.20.40.1"
_is_ip "$SIEM_IP" || msg_err "SIEM address is not an IPv4 address: ${SIEM_IP}"
_is_ip "$SIEM_GW" || msg_err "Gateway is not an IPv4 address: ${SIEM_GW}"
# Two machines on one address take turns answering, and neither one looks broken.
if ping -c 2 -W 1 "$SIEM_IP" >/dev/null 2>&1; then
  msg_err "${SIEM_IP} already answers: another machine has that address. Choose a free one."
fi
msg_ok "Nothing answers at ${SIEM_IP}"

# The resolver is the gateway by default, and that is deliberate. A guest
# pointed at a public resolver on a split-horizon site resolves its own
# published name to the public address, cannot hairpin because NAT reflection
# is off, and fails in a way that never mentions DNS. Three containers on this
# site were cleared of exactly that.
case "$SIEM_DNS" in
  9.9.9.9|8.8.8.8|1.1.1.1)
    msg_warn "A public resolver on a split-horizon site cannot resolve internal names."
    msg_note "The VLAN gateway (${SIEM_GW}) is almost always the right answer here." ;;
esac

_ask SIEM_FQDN "Dashboard FQDN"             "siem.tomorrowssolutions.com"
_ask PROXY_IP  "Reverse proxy (NPMplus)"    "10.20.10.10"
_is_ip "$PROXY_IP" || msg_err "Proxy address is not an IPv4 address: ${PROXY_IP}"

# ── access ───────────────────────────────────────────────────────────────────
_ask ADMIN_USER "Admin user"                "siemadmin"
_default_key=""
for k in /root/.ssh/id_ed25519.pub /root/.ssh/id_rsa.pub /root/.ssh/authorized_keys; do
  [ -s "$k" ] && { _default_key="$k"; break; }
done
_ask SSH_PUBKEY_FILE "SSH public key file"  "${_default_key:-/root/.ssh/id_ed25519.pub}"
[ -s "$SSH_PUBKEY_FILE" ] || msg_err "No SSH key at ${SSH_PUBKEY_FILE}. Password login is not enabled, so you would lock yourself out."

_ask MGMT_CIDR "Management source CIDR"     "10.20.1.0/24"

# ── agents ───────────────────────────────────────────────────────────────────
# Generated rather than asked for. An enrolment password an operator invents
# under time pressure ends up in a runbook, and this one is printed once and
# stored 0600 on the VM where siem-enroll.sh reads it back.
AGENT_ENROLL_PASSWORD="${AGENT_ENROLL_PASSWORD:-$(head -c 32 /dev/urandom | base64 | tr -d '/+=' | cut -c1-24)}"
# A comma-separated list of addresses, networks (a.b.c.d/nn) and ranges
# (first-last). 1.1 read "A/24-B/24" as the two networks A and B, so every
# tenant between them was refused.
_ask WASP_NETS "Agent networks"             "10.20.101.0-10.20.110.255"
WASP_NETS=$(printf '%s' "$WASP_NETS" | tr -d ' ')
for _n in ${WASP_NETS//,/ }; do
  case "$_n" in
    *-*) case "$_n" in */*) msg_err "Write a range as first-last without a prefix: 10.20.101.0-10.20.110.255 (got ${_n})" ;; esac
         _is_ip "${_n%-*}" && _is_ip "${_n#*-}" || msg_err "Not an address range: ${_n}" ;;
    */*) _is_ip "${_n%/*}" && [ "${_n#*/}" -ge 8 ] 2>/dev/null && [ "${_n#*/}" -le 32 ] || msg_err "Not a network: ${_n}" ;;
    *)   _is_ip "$_n" || msg_err "Not an address: ${_n}" ;;
  esac
done

export VMID VM_NAME TIMEZONE CORES MEMORY_MB DISK_GB STORAGE BRIDGE VLAN \
       SIEM_IP SIEM_CIDR SIEM_GW SIEM_DNS SIEM_FQDN PROXY_IP \
       ADMIN_USER SSH_PUBKEY_FILE MGMT_CIDR AGENT_ENROLL_PASSWORD WASP_NETS

# ── the plan ─────────────────────────────────────────────────────────────────
msg_hdr "Plan"
cat <<PLAN
     VM            ${VMID}  ${VM_NAME}
     Resources     ${CORES} vCPU, ${MEMORY_MB} MiB, ${DISK_GB} GB on ${STORAGE}
     Network       ${SIEM_IP}/${SIEM_CIDR} via ${SIEM_GW}, ${BRIDGE} tag ${VLAN}
     Resolver      ${SIEM_DNS}
     Dashboard     https://${SIEM_FQDN}  (published by ${PROXY_IP}, not direct)
     Wazuh         ${WAZUH_STREAM}, single node, indexer bound to localhost
     Branding      $(basename "$BRAND_PACK")
     Admin         ${ADMIN_USER}, key from $(basename "$SSH_PUBKEY_FILE")
     Agent ports   1514/tcp events, 1515/tcp enrolment, from ${WASP_NETS}

     Needs these OPNsense rules to already exist (opnsense/FIREWALL.md):
       ${WASP_NETS}  ->  ${SIEM_IP}  1514,1515/tcp
       ${PROXY_IP}        ->  ${SIEM_IP}  443/tcp
       ${MGMT_CIDR}     ->  ${SIEM_IP}  22,443,55000/tcp
PLAN

if [ "$PLAN_ONLY" = 1 ]; then
  msg_hdr "Plan only"
  msg_ok "Nothing was written."
  exit 0
fi

if [ "$ASSUME_YES" != 1 ]; then
  printf '\n  Type %sBUILD%s to proceed: ' "$BD" "$CL"
  # A bare `read` cannot tell "declined" from "no terminal", and the second
  # must never be taken as consent.
  if ! IFS= read -r _c <&0; then msg_err "No terminal to confirm on. Use --yes if that is intended."; fi
  [ "$_c" = "BUILD" ] || msg_err "Not confirmed."
fi

# Record the answers so the next tenant is a replay, not a re-type.
ANSWERS_OUT="${REPO_DIR}/answers-${VM_NAME}-${VMID}.env"
{
  echo "# generated by wazuh-vm-proxmox ${SIEM_VERSION} on $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# contains the agent enrolment password — chmod 600, do not commit"
  for v in VMID VM_NAME TIMEZONE CORES MEMORY_MB DISK_GB STORAGE BRIDGE VLAN \
           SIEM_IP SIEM_CIDR SIEM_GW SIEM_DNS SIEM_FQDN PROXY_IP ADMIN_USER \
           SSH_PUBKEY_FILE MGMT_CIDR WASP_NETS AGENT_ENROLL_PASSWORD; do
    eval "printf '%s=%q\n' \"\$v\" \"\${$v}\""
  done
} > "$ANSWERS_OUT"
chmod 600 "$ANSWERS_OUT"
msg_ok "Answers written to $(basename "$ANSWERS_OUT") (0600)"
