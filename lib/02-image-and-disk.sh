# shellcheck shell=bash
# =============================================================================
# 02-image-and-disk — get a verified Ubuntu 24.04 cloud image and size it
# =============================================================================
msg_hdr "Base image"

IMG_NAME="ubuntu-24.04-server-cloudimg-amd64.img"
IMG_BASE="https://cloud-images.ubuntu.com/releases/24.04/release"
IMG_CACHE="/var/lib/vz/template/iso"
WORK_DIR="$(mktemp -d /var/tmp/siem-build.XXXXXX)"
WORK_IMG="${WORK_DIR}/${VM_NAME}-${VMID}.qcow2"
export IMG_NAME IMG_CACHE WORK_DIR WORK_IMG

mkdir -p "$IMG_CACHE"

# Verified, not just downloaded. The image is the root of trust for everything
# the VM runs; "it came over https" is a statement about the transport, not
# about the file. SHA256SUMS is fetched alongside and the sum is checked even
# when the image was already cached, because a cached file is one an earlier
# run or another tool put there.
if [ ! -s "${IMG_CACHE}/${IMG_NAME}" ]; then
  command -v curl >/dev/null 2>&1 || msg_err "curl is absent and ${IMG_CACHE}/${IMG_NAME} is not present."
  msg_note "Fetching ${IMG_NAME} (about 600 MB)…"
  curl -fL --progress-bar -o "${IMG_CACHE}/${IMG_NAME}.part" "${IMG_BASE}/${IMG_NAME}" \
    || msg_err "Download failed. Place ${IMG_NAME} in ${IMG_CACHE} by hand and re-run."
  mv "${IMG_CACHE}/${IMG_NAME}.part" "${IMG_CACHE}/${IMG_NAME}"
fi

if command -v curl >/dev/null 2>&1 \
   && curl -fsSL -o "${WORK_DIR}/SHA256SUMS" "${IMG_BASE}/SHA256SUMS" 2>/dev/null; then
  _want=$(awk -v f="*${IMG_NAME}" '$2==f {print $1}' "${WORK_DIR}/SHA256SUMS" | head -1)
  if [ -n "$_want" ]; then
    _got=$(sha256sum "${IMG_CACHE}/${IMG_NAME}" | awk '{print $1}')
    [ "$_want" = "$_got" ] || msg_err "Checksum mismatch on ${IMG_NAME}. Delete it from ${IMG_CACHE} and re-run."
    msg_ok "Image checksum verified against upstream SHA256SUMS"
  else
    msg_warn "SHA256SUMS fetched but has no entry for ${IMG_NAME} — not verified."
  fi
else
  msg_warn "Could not fetch SHA256SUMS — the image was NOT verified."
  msg_note "That is recorded in /etc/siem-install/vars.sh as UNVERIFIED_IMAGE=1."
  UNVERIFIED_IMAGE=1
fi
export UNVERIFIED_IMAGE="${UNVERIFIED_IMAGE:-0}"

cp --reflink=auto "${IMG_CACHE}/${IMG_NAME}" "$WORK_IMG"
qemu-img resize -f qcow2 "$WORK_IMG" "${DISK_GB}G" >/dev/null
msg_ok "Working image at ${DISK_GB} GB"

# Cleaned up on any exit, including a failure partway through the inject. A
# left-behind nbd attachment is the thing that makes the *next* run fail in a
# way that looks unrelated.
cleanup_build() {
  mountpoint -q "${WORK_DIR}/mnt" 2>/dev/null && umount -R "${WORK_DIR}/mnt" 2>/dev/null || true
  [ -n "${NBD_DEV:-}" ] && qemu-nbd -d "$NBD_DEV" >/dev/null 2>&1 || true
  [ -n "${WORK_DIR:-}" ] && rm -rf "$WORK_DIR" 2>/dev/null || true
}
trap cleanup_build EXIT
