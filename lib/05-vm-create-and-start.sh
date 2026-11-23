# shellcheck shell=bash
# =============================================================================
# 05-vm-create-and-start — create the VM, import the disk, boot it
# =============================================================================
msg_hdr "VM"

qm status "$VMID" >/dev/null 2>&1 && msg_err "VM ${VMID} already exists. Pick another ID or 'qm destroy ${VMID}'."

qm create "$VMID" \
  --name "$VM_NAME" \
  --cores "$CORES" \
  --memory "$MEMORY_MB" \
  --balloon 0 \
  --cpu host \
  --machine q35 \
  --bios ovmf \
  --ostype l26 \
  --scsihw virtio-scsi-single \
  --net0 "virtio,bridge=${BRIDGE},tag=${VLAN}" \
  --agent enabled=1 \
  --serial0 socket \
  --vga serial0 \
  --onboot 1 \
  --tags "siem,wazuh,vlan${VLAN}" \
  --description "Wazuh ${WAZUH_STREAM} SIEM — built by wazuh-vm-proxmox ${SIEM_VERSION} on $(date -u +%Y-%m-%d)" \
  >/dev/null
msg_ok "VM ${VMID} created"

# balloon=0 is deliberate. Ballooning reclaims memory the indexer's JVM
# believes it still has; the symptom is heap pressure and shard failures that
# look like a Wazuh problem and are a hypervisor setting.

qm set "$VMID" --efidisk0 "${STORAGE}:0,efitype=4m,pre-enrolled-keys=0" >/dev/null
qm importdisk "$VMID" "$WORK_IMG" "$STORAGE" --format qcow2 >/dev/null 2>&1 \
  || qm importdisk "$VMID" "$WORK_IMG" "$STORAGE" >/dev/null
_disk=$(qm config "$VMID" | awk -F': *' '/^unused0:/ {print $2}')
[ -n "$_disk" ] || msg_err "Disk import produced no unused0 entry; check 'qm config ${VMID}'."
qm set "$VMID" --scsi0 "${_disk},discard=on,iothread=1,ssd=1" >/dev/null
qm set "$VMID" --boot "order=scsi0" >/dev/null
msg_ok "Disk imported and attached"

# Cloud-init handles only the boring parts — user, key, address. Everything
# interesting was injected offline in stage 04, so a cloud-init that behaves
# unexpectedly cannot leave the SIEM unconfigured.
qm set "$VMID" --ide2 "${STORAGE}:cloudinit" >/dev/null
qm set "$VMID" --ciuser "$ADMIN_USER" >/dev/null
qm set "$VMID" --sshkeys "$SSH_PUBKEY_FILE" >/dev/null
qm set "$VMID" --ipconfig0 "ip=${SIEM_IP}/${SIEM_CIDR},gw=${SIEM_GW}" >/dev/null
qm set "$VMID" --nameserver "$SIEM_DNS" >/dev/null
qm set "$VMID" --searchdomain "${SIEM_FQDN#*.}" >/dev/null
qm set "$VMID" --ciupgrade 0 >/dev/null 2>&1 || true
msg_ok "Cloud-init configured (${ADMIN_USER}@${SIEM_IP}, key only)"

qm start "$VMID" >/dev/null
msg_ok "VM started"
