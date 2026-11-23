# shellcheck shell=bash
# =============================================================================
# 04-payload-inject — write the payload into the image before first boot
# =============================================================================
# Offline, over nbd, rather than pushed by SSH after boot. The SIEM then comes
# up configured on a segment the Proxmox host may not yet be able to reach,
# which on a firewalled site is the normal state when standing one up — and it
# means a failed build leaves a disk image to inspect, not a half-provisioned
# running VM.
# =============================================================================
msg_hdr "Payload inject"

qemu-nbd --connect="$NBD_DEV" -f qcow2 "$WORK_IMG" \
  || msg_err "qemu-nbd could not attach ${WORK_IMG} to ${NBD_DEV}."

# The kernel needs a moment to publish the partitions; without the wait the
# partition node is simply absent and the mount below fails with ENOENT, which
# reads like a bad image rather than a race.
for _ in $(seq 1 20); do
  [ -b "${NBD_DEV}p1" ] && break
  partprobe "$NBD_DEV" >/dev/null 2>&1 || true
  sleep 0.5
done

# Ubuntu's cloud image is GPT with a small BIOS boot partition and a UEFI ESP
# ahead of the root filesystem, so the root is not reliably p1. Pick the
# largest partition that actually carries a root tree rather than assuming an
# index — the layout has changed between LTS releases before.
ROOT_PART=""
for p in "${NBD_DEV}"p*; do
  [ -b "$p" ] || continue
  blkid -o value -s TYPE "$p" 2>/dev/null | grep -qE '^(ext4|xfs)$' || continue
  ROOT_PART="$p"
done
[ -n "$ROOT_PART" ] || { qemu-nbd -d "$NBD_DEV" >/dev/null 2>&1; msg_err "No ext4/xfs root partition found in the image."; }

MNT="${WORK_DIR}/mnt"
mkdir -p "$MNT"
mount "$ROOT_PART" "$MNT" || msg_err "Could not mount ${ROOT_PART}."
[ -d "${MNT}/etc" ] && [ -d "${MNT}/usr" ] \
  || msg_err "${ROOT_PART} mounted but does not look like a root filesystem."
msg_ok "Root filesystem mounted from ${ROOT_PART}"

# ── the payload ──────────────────────────────────────────────────────────────
install -d -m 0755 "${MNT}/opt/siem"
cp -a "${REPO_DIR}/payload/." "${MNT}/opt/siem/"
find "${MNT}/opt/siem" -name '*.sh' -exec chmod 0755 {} +

install -d -m 0755 "${MNT}/opt/siem/branding"
cp -a "${BRAND_PACK}/." "${MNT}/opt/siem/branding/"
rm -rf "${MNT}/opt/siem/branding/src"       # the master artwork is not needed on the guest
msg_ok "Payload and branding written to /opt/siem"

install -d -m 0700 "${MNT}/etc/siem-install"
install -m 0600 "${GEN}/vars.sh" "${MNT}/etc/siem-install/vars.sh"
[ -f "${GEN}/brand.env" ] && install -m 0644 "${GEN}/brand.env" "${MNT}/etc/siem-install/brand.env"

# ── tools on PATH ────────────────────────────────────────────────────────────
install -d -m 0755 "${MNT}/usr/local/bin"
for t in "${REPO_DIR}"/payload/bin/*.sh; do
  [ -e "$t" ] || continue
  install -m 0755 "$t" "${MNT}/usr/local/bin/$(basename "$t")"
done
msg_ok "siem-* tools installed to /usr/local/bin"

# ── first boot ───────────────────────────────────────────────────────────────
install -m 0644 "${GEN}/siem-firstboot.service" "${MNT}/etc/systemd/system/siem-firstboot.service"
install -d -m 0755 "${MNT}/etc/systemd/system/multi-user.target.wants"
ln -sf ../siem-firstboot.service \
  "${MNT}/etc/systemd/system/multi-user.target.wants/siem-firstboot.service"
install -m 0644 "${GEN}/issue.net" "${MNT}/etc/issue.net"
msg_ok "First-boot unit enabled"

# ── indexer kernel requirements, set before anything needs them ──────────────
# The indexer refuses to start without vm.max_map_count, and the message it
# gives is an OpenSearch bootstrap check that does not mention Wazuh. Setting
# it here means the first boot does not have to reboot to apply it.
cat > "${MNT}/etc/sysctl.d/99-wazuh-indexer.conf" <<'SYSCTL'
# Required by the Wazuh indexer (OpenSearch). Without it the service fails a
# bootstrap check at startup and the error names OpenSearch, not Wazuh.
vm.max_map_count = 262144
vm.swappiness = 1
SYSCTL
msg_ok "Indexer sysctls staged"

# ── resolver ─────────────────────────────────────────────────────────────────
# cloud-init sets this from the Proxmox cloud-init drive, but systemd-resolved
# on Ubuntu will happily keep a stub pointing elsewhere. Pinning it here avoids
# the split-horizon failure where the guest resolves its own published name to
# the public address and cannot hairpin.
install -d -m 0755 "${MNT}/etc/systemd/resolved.conf.d"
cat > "${MNT}/etc/systemd/resolved.conf.d/99-siem.conf" <<RESOLVED
[Resolve]
DNS=${SIEM_DNS}
Domains=~.
RESOLVED

sync
umount -R "$MNT"
qemu-nbd -d "$NBD_DEV" >/dev/null 2>&1
msg_ok "Image detached cleanly"
