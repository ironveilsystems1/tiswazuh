# shellcheck shell=bash
# Base OS: time, kernel settings the indexer needs, a local firewall, and
# unattended security updates. Everything here is cheap and everything here is
# a thing you only notice the absence of during an incident.

timedatectl set-timezone "$TIMEZONE" 2>/dev/null || warn "could not set timezone ${TIMEZONE}"
ok "timezone ${TIMEZONE}"

sysctl --system >/dev/null 2>&1 || true
_mm=$(sysctl -n vm.max_map_count)
[ "${_mm:-0}" -ge 262144 ] || die "vm.max_map_count is ${_mm}; the indexer will fail its bootstrap check"
ok "vm.max_map_count ${_mm}"

# cloud-init brings the network up, and Ubuntu starts its own apt runs on first
# boot. Wait for the one and queue behind the other.
for _i in $(seq 1 60); do
  curl -fsS -m 5 -o /dev/null https://packages.wazuh.com/key/GPG-KEY-WAZUH 2>/dev/null && break
  [ "$_i" = 60 ] && die "packages.wazuh.com is not reachable after 5 minutes: check the gateway, the resolver and the firewall's outbound rule"
  sleep 5
done
ok "internet reachable"
export DEBIAN_FRONTEND=noninteractive
echo 'DPkg::Lock::Timeout "900";' > /etc/apt/apt.conf.d/90-siem-lock
apt-get update -qq
apt-get install -y -qq curl gnupg apt-transport-https jq nftables chrony \
                      unattended-upgrades qemu-guest-agent >/dev/null
systemctl enable --now qemu-guest-agent chrony >/dev/null 2>&1 || true
ok "base packages"

# Local firewall. The OPNsense rules are the real control; this is the second
# layer, and it is the one that still applies if the VM is ever moved to a
# segment where those rules do not exist.
#
# 1514/1515 are open to the agent networks only, 443/22/55000 to management and
# the proxy. 9200 is absent on purpose: the indexer binds to localhost and
# nothing outside this host has any business talking to it.
cat > /etc/nftables.conf <<NFT
#!/usr/sbin/nft -f
flush ruleset
table inet filter {
  set agent_nets { type ipv4_addr; flags interval; elements = { ${WASP_NETS} } }
  set mgmt_nets  { type ipv4_addr; flags interval; elements = { ${MGMT_CIDR}, ${PROXY_IP}/32 } }

  chain input {
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
    ct state invalid drop
    ip protocol icmp icmp type echo-request limit rate 5/second accept

    ip saddr @agent_nets tcp dport { 1514, 1515 } accept comment "wazuh agents"
    ip saddr @mgmt_nets  tcp dport { 22, 443, 55000 } accept comment "mgmt and proxy"
  }
  chain forward { type filter hook forward priority 0; policy drop; }
  chain output  { type filter hook output  priority 0; policy accept; }
}
NFT
nft -c -f /etc/nftables.conf || die "generated nftables ruleset does not parse"
systemctl enable --now nftables >/dev/null 2>&1
nft -f /etc/nftables.conf
ok "nftables loaded (agents ${WASP_NETS}; mgmt ${MGMT_CIDR} and ${PROXY_IP})"

# sshd: keys only. cloud-init installed the operator's key; a password login
# path here would be the weakest thing on a host whose job is watching for
# weak things.
# 00-, because sshd keeps the FIRST value it reads and cloud-init writes 50-.
cat > /etc/ssh/sshd_config.d/00-siem.conf <<'SSHD'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
X11Forwarding no
Banner /etc/issue.net
SSHD
systemctl restart ssh >/dev/null 2>&1 || systemctl restart sshd >/dev/null 2>&1 || true
ok "sshd: key authentication only"

cat > /etc/apt/apt.conf.d/20auto-upgrades <<'AUTO'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
AUTO
ok "unattended security updates on"
