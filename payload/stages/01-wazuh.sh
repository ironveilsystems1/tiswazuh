# shellcheck shell=bash
# Wazuh all-in-one: indexer, manager, dashboard and filebeat on one node.
#
# Uses Wazuh's own installation assistant rather than hand-placing packages.
# It generates the internal certificates, sets the inter-component passwords
# and wires filebeat to the indexer — all of which are easy to get subtly
# wrong by hand and produce a stack that starts cleanly and indexes nothing.

cd /root
if [ ! -s wazuh-install.sh ]; then
  curl -fsSLO "https://packages.wazuh.com/${WAZUH_STREAM}/wazuh-install.sh" \
    || die "could not fetch wazuh-install.sh for stream ${WAZUH_STREAM}"
fi
chmod 700 wazuh-install.sh
ok "installation assistant fetched (stream ${WAZUH_STREAM})"

# -a is all-in-one; -i skips the health check, which on a 4 vCPU guest fails on
# a core count Wazuh itself documents as sufficient for this tier.
if [ ! -f /var/lib/siem/.wazuh-installed ]; then
  bash ./wazuh-install.sh -a -i 2>&1 | sed 's/^/    /; s/Password: .*/Password: (in \/root\/siem-credentials.txt)/' \
    || die "wazuh-install.sh failed — see ${LOG} and /var/log/wazuh-install.log"
  touch /var/lib/siem/.wazuh-installed
fi
ok "Wazuh installed"

# The assistant writes the generated passwords into wazuh-install-files.tar.
# Extract them once, to a 0600 file, and say where they are. Leaving them only
# in a tarball named after the installer is how they get lost.
if [ -f /root/wazuh-install-files.tar ] && [ ! -s /root/siem-credentials.txt ]; then
  tar -xf /root/wazuh-install-files.tar -C /root wazuh-install-files/wazuh-passwords.txt 2>/dev/null || true
  {
    echo "# SIEM credentials — generated $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# Dashboard: https://${SIEM_FQDN}   (published by the proxy at ${PROXY_IP})"
    echo
    cat /root/wazuh-install-files/wazuh-passwords.txt 2>/dev/null || echo "(wazuh-passwords.txt not present)"
    echo
    echo "# Agent enrolment password (used by siem-enroll.sh):"
    echo "AGENT_ENROLL_PASSWORD='${AGENT_ENROLL_PASSWORD}'"
  } > /root/siem-credentials.txt
  chmod 600 /root/siem-credentials.txt
  ok "credentials written to /root/siem-credentials.txt (0600)"
fi

chmod 700 /root/wazuh-install-files 2>/dev/null || true

# Held, so an unattended upgrade cannot move one component at 06:00 without the
# others. Held only now: 1.1 blocked the packages before they were installed.
#   To upgrade: apt-mark unhold <these>, upgrade, siem-brand.sh apply.
apt-mark hold wazuh-manager wazuh-indexer wazuh-dashboard filebeat >/dev/null
ok "Wazuh components held out of unattended upgrades"

for svc in wazuh-indexer wazuh-manager wazuh-dashboard filebeat; do
  systemctl is-enabled "$svc" >/dev/null 2>&1 || systemctl enable "$svc" >/dev/null 2>&1 || true
  systemctl is-active  "$svc" >/dev/null 2>&1 || warn "${svc} is not active yet"
done
ok "services enabled"
