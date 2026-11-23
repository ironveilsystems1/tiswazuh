# shellcheck shell=bash
# WASP fleet: decoders, rules, and the shared agent config.
#
# The shared config matters more than it looks. Putting the log paths in
# /var/ossec/etc/shared/wasp/agent.conf means a tenant is enrolled by name and
# group and then collects the right things automatically — the alternative is
# per-host ossec.conf edits inside ten containers, which drift the moment
# anyone is in a hurry.

install -d -m 0750 -o wazuh -g wazuh /var/ossec/etc/shared/wasp 2>/dev/null || true

cat > /var/ossec/etc/shared/wasp/agent.conf <<'AGENTCONF'
<agent_config>

  <!-- Apache, via WASP's bind-mounted log directory. These carry the real
       client address only because mod_remoteip is configured correctly on the
       tenant; if an agent reports the proxy address for every event, that is
       the tenant's RemoteIPInternalProxy setting, not a Wazuh problem. -->
  <localfile>
    <log_format>apache</log_format>
    <location>/host/wp/logs/access.log</location>
  </localfile>
  <localfile>
    <log_format>apache</log_format>
    <location>/host/wp/logs/error.log</location>
  </localfile>

  <!-- WASP's own events. /var/log/messages is the busybox syslogd sink on an
       Alpine WASP VM, and it is where every `logger -t wasp-*` line lands:
       wasp_integrity results, wasp-hive report failures, wasp-rotate, the
       nft-egress-drop counters and wp-db-backup. WASP's README states that a
       Wazuh rule matching `wasp_integrity` on result=FAIL "is the whole
       integration" — and it only works if this file is collected. -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/host/messages</location>
  </localfile>

  <!-- Provisioning and hardening history. Low volume, high value during an
       incident: it answers "what was this VM configured to do" without an
       interactive session on it. -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/host/wp-install.log</location>
  </localfile>

  <!-- CrowdSec decisions. Wazuh does not replace CrowdSec; it records what
       CrowdSec did so a ban can be correlated with what preceded it. -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/host/crowdsec/crowdsec.log</location>
  </localfile>

  <!-- File integrity on the parts of WordPress that change when something is
       wrong. Core is excluded: it comes from a pinned image and is replaced,
       not patched, so it is noise here. wp-content is where a backdoor lands. -->
  <syscheck>
    <disabled>no</disabled>
    <frequency>21600</frequency>
    <alert_new_files>yes</alert_new_files>
    <directories check_all="yes" realtime="yes" report_changes="yes">/host/html/wp-content/plugins</directories>
    <directories check_all="yes" realtime="yes" report_changes="yes">/host/html/wp-content/themes</directories>
    <directories check_all="yes" realtime="yes" report_changes="yes">/host/html/wp-content/mu-plugins</directories>
    <directories check_all="yes" realtime="yes">/host/html/wp-config.php</directories>
    <ignore type="sregex">\.log$|/cache/|/uploads/</ignore>
  </syscheck>

</agent_config>
AGENTCONF
chown wazuh:wazuh /var/ossec/etc/shared/wasp/agent.conf 2>/dev/null || true
chmod 660 /var/ossec/etc/shared/wasp/agent.conf
ok "shared agent config written for group 'wasp'"

for f in /opt/siem/rules/wasp_decoders.xml; do
  install -m 660 -o wazuh -g wazuh "$f" /var/ossec/etc/decoders/ 2>/dev/null \
    || install -m 660 "$f" /var/ossec/etc/decoders/
done
for f in /opt/siem/rules/wasp_rules.xml; do
  install -m 660 -o wazuh -g wazuh "$f" /var/ossec/etc/rules/ 2>/dev/null \
    || install -m 660 "$f" /var/ossec/etc/rules/
done
ok "WASP decoders and rules installed"

# Verify before restarting. A malformed rule file makes wazuh-manager refuse to
# start, and discovering that from a dead manager is worse than discovering it
# from a parse error.
if /var/ossec/bin/wazuh-logtest -t >/dev/null 2>&1; then
  ok "rule and decoder set parses"
else
  /var/ossec/bin/wazuh-logtest -t 2>&1 | sed 's/^/    /' | tail -20
  die "the rule or decoder set does not parse — manager not restarted"
fi

systemctl restart wazuh-manager
ok "manager restarted"
