# Architecture

## Where it sits

```
                         internet
                            │
                   Comcast gateway (port forwards)
                            │
                    ┌───────────────┐
                    │   OPNsense    │  CrowdSec, split-horizon DNS,
                    │   (tispve)    │  NAT reflection disabled
                    └───┬───────┬───┘
         PROXY (10)     │       │      SVCS (40)
      ┌─────────────────┘       └───────────────────┐
      │                                             │
┌─────▼──────┐  443, published              ┌───────▼────────┐
│  NPMplus   │ ───────────────────────────► │  SIEM          │
│ 10.20.10.10│                              │  10.20.40.40   │
│  CrowdSec  │                              │  Wazuh 4.14    │
└────────────┘                              │  all-in-one    │
                                            └───────▲────────┘
      WP01..WP10 (101..110)                         │
┌──────────────────────────────┐    1514 events     │
│  WASP tenants                │    1515 enrolment  │
│  10.20.10x.10, Alpine+podman │ ───────────────────┘
│  wazuh-agent container       │
└──────────────────────────────┘
```

## Trust boundaries

| Boundary | Enforced by | Why it is there |
|---|---|---|
| Internet → anything | OPNsense + CrowdSec | unchanged by this project |
| Tenant → SIEM | OPNsense rule + tenant nftables + SIEM nftables | three layers because the agent protocol cannot use the egress proxy, so the usual outbound control does not apply |
| SIEM dashboard | NPMplus only | inherits certificate handling, CrowdSec and access logging; never published directly |
| Indexer (9200) | localhost bind + nftables default-drop | holds every alert; nothing off-host has a reason to reach it |
| Enrolment (1515) | `authd` password + firewall | the firewall alone is one control, and this platform does not do one control |

A tenant can send events to the SIEM and nothing else. The SIEM can reach the
tenants on nothing at all — collection is agent-push, not manager-pull, so a
compromised SIEM gains no path into the estate it watches. That is the main
reason this is a VM: in an LXC the SIEM would share a kernel with the
hypervisor running everything it monitors.

## Why the pieces are where they are

**All-in-one on one VM.** Below ~100 agents, splitting indexer, manager and
dashboard across VMs adds failure modes without adding capacity. Past that it
stops being true, and this tooling is not what you want then.

**Agent push, not manager pull.** Wazuh's agentless SSH checks would avoid the
container entirely, and would mean the SIEM holds SSH credentials for every
tenant. That trades a monitoring problem for a lateral-movement problem.

**Collection config on the manager.** `/var/ossec/etc/shared/wasp/agent.conf`
is the single definition of what a WASP tenant collects. Per-host
configuration drifts the first time someone is in a hurry, and the drift is
invisible until the log you needed was not being collected on that one host.

**Branding re-applied, not installed.** A Wazuh package upgrade replaces
`opensearch_dashboards.yml` and the plugin asset directory. Treating branding
as a one-time step means it silently reverts on the next upgrade, so it is a
command (`siem-brand.sh`) that `siem-validate.sh` checks by fetching an asset
over HTTP rather than by reading the config back.

## Boot sequence

```
qm start
  └─ cloud-init          user, SSH key, address        (Proxmox cloud-init drive)
  └─ siem-firstboot      /opt/siem/install-siem.sh     (injected offline, stage 04)
       00-base           timezone, sysctls, nftables, sshd, unattended upgrades
       01-wazuh          wazuh-install.sh -a, credentials to 0600
       02-branding       siem-brand.sh apply
       03-enrollment     authd password, groups wasp/proxy/infra
       04-wasp-rules     shared agent.conf (WASP, NPMplus), rules, checks, restart, sample lines
       05-retention      ISM policy, disk guard, nightly backup
  └─ marks /var/lib/siem/.installed and disables itself
```

Each stage writes a marker, so a failed run resumes rather than repeating. A
failure leaves the unit **enabled**, so a reboot retries — the alternative is
booting into a half-installed SIEM that reports nothing and looks fine, which
is the failure this whole shape exists to avoid.

## What the payload knows

`/etc/siem-install/vars.sh` (0600) is the single source of truth on the guest:
version, addresses, FQDN, brand pack name, enrolment password. Every stage and
every `siem-*` tool reads it. Values are quoted at write time, not read time,
so a value containing a space cannot become two arguments four files later.
