# The firewall's own reports

OPNsense has an official plugin for the Wazuh agent. It adds who signs in to the firewall,
every saved change, and the alerts of its intrusion detection, if you use that.

Do this after the SIEM is on release 1.6 (`siem-update.sh`), because the group `opnsense`
comes with it.

1. **System → Firmware → Plugins**: install `os-wazuh-agent`.
2. **Services → Wazuh Agent → Settings**:

| Setting | Value |
|---|---|
| Manager hostname | the SIEM's address |
| Agent name | `opnsense` |
| Password | on the SIEM: `/root/siem-credentials.txt` |
| Applications | `audit`, and `sshd` if you use SSH |
| Intrusion detection events | on only if Suricata runs, with alerts only: it can be a flood |
| Active response, and both "Remote commands" | **off** |

3. On the SIEM, put it in its group:
   `/var/ossec/bin/agent_groups -a -i <agent number> -g opnsense -q`
4. Sign out of the firewall and in again. The dashboard shows rule 100401.

**Why off?** With them on, whoever breaks into the SIEM can run commands on the firewall.
CrowdSec already blocks attackers there.

**Leave `filterlog` out.** It is every packet the firewall refuses: thousands of lines an
hour, and nothing you would act on.

The firewall's address on the SIEM's network must be in the SIEM's agent networks
(`FIREWALL.md`).
