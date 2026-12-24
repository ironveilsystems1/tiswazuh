# shellcheck shell=bash
# WASP fleet: rules, and the shared agent config.
#
# The shared config matters more than it looks. Putting the log paths in
# /var/ossec/etc/shared/wasp/agent.conf means a tenant is enrolled by name and
# group and then collects the right things automatically — the alternative is
# per-host ossec.conf edits inside ten containers, which drift the moment
# anyone is in a hurry.

install -d -m 0750 -o wazuh -g wazuh /var/ossec/etc/shared/wasp 2>/dev/null || true

cat > /var/ossec/etc/shared/wasp/agent.conf <<'AGENTCONF'
<agent_config>

  <!-- Every WASP security event, one JSON object per line. The main source.
       only-future-events no: after a restart the agent carries on where it
       stopped. By default it skips what was written meanwhile, and the minutes
       around a reboot are the ones worth seeing. -->
  <localfile>
    <log_format>json</log_format>
    <location>/host/wp/logs/wasp-events.log</location>
    <only-future-events>no</only-future-events>
  </localfile>

  <!-- Apache. The first field is the real visitor, not the reverse proxy. -->
  <localfile>
    <log_format>apache</log_format>
    <location>/host/wp/logs/access.log</location>
  </localfile>
  <localfile>
    <log_format>apache</log_format>
    <location>/host/wp/logs/error.log</location>
  </localfile>

  <!-- The VM's syslog. The firewall's drop lines are only here. -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/host/log/messages</location>
    <only-future-events>no</only-future-events>
  </localfile>

  <!-- wp-content is where a backdoor lands. -->
  <syscheck>
    <disabled>no</disabled>
    <frequency>21600</frequency>
    <directories check_all="yes" realtime="yes" report_changes="yes">/host/html/wp-content/plugins</directories>
    <directories check_all="yes" realtime="yes" report_changes="yes">/host/html/wp-content/themes</directories>
    <directories check_all="yes" realtime="yes" report_changes="yes">/host/html/wp-content/mu-plugins</directories>
    <!-- No report_changes: it would copy the database password into an alert. -->
    <directories check_all="yes" realtime="yes">/host/html/wp-config.php</directories>
    <ignore type="sregex">.log$|/cache/|/uploads/</ignore>
  </syscheck>

  <!-- Off: they would describe the agent's container, not the VM, and report
       its packages as the VM's. WASP scans the VM itself (wasp-host-scan.sh). -->
  <rootcheck><disabled>yes</disabled></rootcheck>
  <sca><enabled>no</enabled></sca>
  <wodle name="syscollector"><disabled>yes</disabled></wodle>

</agent_config>
AGENTCONF
chown wazuh:wazuh /var/ossec/etc/shared/wasp/agent.conf
chmod 660 /var/ossec/etc/shared/wasp/agent.conf
/var/ossec/bin/verify-agent-conf -f /var/ossec/etc/shared/wasp/agent.conf >/tmp/vac 2>&1 \
  || { sed 's/^/    /' /tmp/vac; die "the shared agent config is not valid"; }
ok "shared agent config written for group 'wasp'"

rm -f /var/ossec/etc/decoders/wasp_decoders.xml
install -m 660 -o wazuh -g wazuh /opt/siem/rules/wasp_rules.xml /var/ossec/etc/rules/wasp_rules.xml
ok "WASP rules installed"

# Checked before the restart: a rule file Wazuh cannot read keeps the manager
# from starting. (wazuh-logtest has no such option; 1.1 stopped here.)
if /var/ossec/bin/wazuh-analysisd -t >/tmp/adt 2>&1; then
  ok "rules are valid"
else
  tail -20 /tmp/adt | sed 's/^/    /'
  die "the rules are not valid; the manager was not restarted"
fi

systemctl restart wazuh-manager
ok "manager restarted"

# Does each kind of line raise the alert it should? The rules' own test.
/usr/local/bin/siem-rules-test.sh || die "a WASP rule does not match what it should"
