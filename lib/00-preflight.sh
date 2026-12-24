# shellcheck shell=bash
# =============================================================================
# 00-preflight — refuse early, with a reason
# =============================================================================
# Everything here is checked before a single prompt, because an installer that
# asks fifteen questions and then dies on a missing tool has wasted the
# operator's attention, which is the scarce resource.
# =============================================================================
msg_hdr "Preflight"

[ "$(id -u)" -eq 0 ] || msg_err "Run as root on the Proxmox node."

for t in qm pvesm pvesh qemu-img qemu-nbd awk sed; do
  command -v "$t" >/dev/null 2>&1 || msg_err "Missing '${t}'. Is this a Proxmox node?"
done
msg_ok "Proxmox tooling present"

# The nbd module is what makes the offline inject possible. Load it now rather
# than at inject time: failing here costs nothing, failing there leaves a
# half-built disk image behind.
if ! lsmod 2>/dev/null | grep -q '^nbd'; then
  modprobe nbd max_part=16 2>/dev/null \
    || msg_err "Cannot load the 'nbd' kernel module; the payload inject needs it."
fi
msg_ok "nbd module loaded"

# A free /dev/nbdN. Not always nbd0 — a previous run that died, or another
# tool, may still hold it, and attaching over the top silently corrupts both.
NBD_DEV=""
for n in $(seq 0 15); do
  d="/dev/nbd${n}"
  [ -b "$d" ] || continue
  if [ "$(cat "/sys/block/nbd${n}/size" 2>/dev/null || echo 0)" = "0" ]; then
    NBD_DEV="$d"; break
  fi
done
[ -n "$NBD_DEV" ] || msg_err "No free /dev/nbdN device. 'qemu-nbd -d /dev/nbd0' may clear a stale one."
export NBD_DEV
msg_ok "Using ${NBD_DEV} for the offline inject"

# Host capacity. Advisory, not fatal: a node can be legitimately overcommitted,
# and the operator knows their workload better than this script does. But an
# 8 GiB guest on a host with 6 GiB uncommitted is worth saying out loud.
HOST_MEM_MB=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
ALLOC_MB=0
for conf in /etc/pve/qemu-server/*.conf; do
  [ -e "$conf" ] || continue
  m=$(awk -F': *' '/^memory:/ {print $2}' "$conf" | head -1)
  ALLOC_MB=$(( ALLOC_MB + ${m:-0} ))
done
export HOST_MEM_MB ALLOC_MB
msg_ok "Host RAM ${HOST_MEM_MB} MiB, already allocated to VMs: ${ALLOC_MB} MiB"

command -v curl >/dev/null 2>&1 || msg_warn "curl absent — you will have to supply the cloud image yourself"

# The branding pack has to exist and be complete before anything is built. A
# missing logo is not discovered until the dashboard renders, by which point
# the VM is up and the operator has stopped watching.
BRAND_PACK="${BRAND_PACK:-${REPO_DIR}/branding/tis}"
export BRAND_PACK
if [ ! -d "$BRAND_PACK" ]; then
  msg_err "Branding pack not found: ${BRAND_PACK}"
fi
_missing=""
for f in app-logo.png app-logo-dark.png healthcheck.png loading.png loading-dark.png \
         reports.png mark-square.png favicon-32.png logo-full.png login-bg.svg brand.env; do
  [ -f "${BRAND_PACK}/${f}" ] || _missing="${_missing} ${f}"
done
if [ -n "$_missing" ]; then
  msg_warn "Branding pack is incomplete:${_missing}"
  msg_note "Regenerate:  python3 ${REPO_DIR}/branding/make-assets.py --src <master.png> --out ${BRAND_PACK}"
  [ "$PLAN_ONLY" = 1 ] || msg_err "Refusing to build with an incomplete brand pack."
else
  # Wazuh rejects a branding asset over 1 MB, and does it quietly.
  _big=$(find "$BRAND_PACK" -maxdepth 1 -name '*.png' -size +1000k -printf '%f ' 2>/dev/null || true)
  [ -z "$_big" ] || msg_err "Over Wazuh's 1 MB asset limit: ${_big}"
  msg_ok "Branding pack complete and within Wazuh's size limit: $(basename "$BRAND_PACK")"
fi
