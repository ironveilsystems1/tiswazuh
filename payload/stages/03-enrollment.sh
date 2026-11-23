# shellcheck shell=bash
# Agent enrolment: a password on authd, and groups that mean something.
#
# authd without a password accepts any host that can reach 1515. The firewall
# already limits who that is, but "the firewall is the only control" is the
# shape of problem this whole platform exists to avoid.

install -d -m 0750 -o root -g wazuh /var/ossec/etc 2>/dev/null || true
printf '%s\n' "${AGENT_ENROLL_PASSWORD}" > /var/ossec/etc/authd.pass
chmod 640 /var/ossec/etc/authd.pass
chown root:wazuh /var/ossec/etc/authd.pass 2>/dev/null || true
ok "enrolment password set on authd"

# Enable authd with password auth and no auto-removal of duplicates by IP:
# WASP tenants have stable addresses, and silently replacing an agent record
# because an address matched is how an agent's history disappears.
python3 - <<'PY'
import re, sys
p = "/var/ossec/etc/ossec.conf"
s = open(p).read()
block = """  <auth>
    <disabled>no</disabled>
    <port>1515</port>
    <use_source_ip>no</use_source_ip>
    <force>
      <enabled>yes</enabled>
      <key_mismatch>yes</key_mismatch>
      <disconnected_time enabled="yes">1h</disconnected_time>
      <after_registration_time>1h</after_registration_time>
    </force>
    <purge>no</purge>
    <use_password>yes</use_password>
    <ssl_verify_host>no</ssl_verify_host>
    <ssl_auto_negotiate>no</ssl_auto_negotiate>
  </auth>
"""
if "<auth>" in s:
    s = re.sub(r"[ \t]*<auth>.*?</auth>\n", block, s, flags=re.S)
else:
    s = s.replace("</ossec_config>", block + "</ossec_config>", 1)
open(p, "w").write(s)
PY
ok "authd configured: password required, source-IP matching off"

# Groups exist so a rule can say "all WASP tenants" without listing them.
for g in wasp proxy infra; do
  /var/ossec/bin/agent_groups -a -g "$g" -q >/dev/null 2>&1 || true
done
ok "agent groups: wasp, proxy, infra"
