# wazuh-vm-proxmox

Builds a branded, single-node Wazuh SIEM as a **Proxmox VM**, sized and
networked for an MSP fleet, and enrols WASP WordPress tenants into it.

Written for the tispve site: OPNsense fronting VLAN-segmented guests, NPMplus
publishing services, CrowdSec enforcing upstream, WASP tenants on WP01–WP10.
Nothing in the tree is specific to one client — the brand is a pluggable pack
(`branding/`) and every address is a prompt or a variable.

---

## Why a VM, and why Ubuntu

**A VM, not the community-scripts LXC.** The usual starting point is

```sh
bash -c "$(curl -fsSL https://raw.githubusercontent.com/community-scripts/ProxmoxVE/main/ct/wazuh.sh)"
```

which builds a Debian **container**. That is a good way to try Wazuh and a poor
way to run it for clients:

- The Wazuh indexer is an OpenSearch fork. It wants `vm.max_map_count=262144`,
  its own memory-lock and ulimit settings, and a JVM heap it can actually
  reserve. In an LXC those are the *host's* kernel parameters — you are tuning
  the hypervisor to suit one guest, and every other guest inherits it.
- A container shares the host kernel, so the SIEM watching your estate sits
  inside the trust boundary of the machine it is watching. A compromised SIEM
  with host-kernel adjacency is a worse day than a compromised VM.
- Snapshots and rollback are per-VM and cheap. `qm snapshot` before an upgrade
  is the difference between a bad upgrade and a lost afternoon.
- Wazuh's own documentation, support matrix and troubleshooting all assume a
  full OS with systemd.

**Ubuntu 24.04 LTS, not Debian.** Wazuh 4.14's supported platforms are Amazon
Linux 2/2023, CentOS Stream 10, RHEL 7–10 and Ubuntu 16.04–24.04. Debian is not
on that list. The `.deb` packages install on Debian and generally work, which is
why the community script gets away with it — but "generally works" is not what
you want underneath a client-facing security product, and it is not a
conversation you want to have with Wazuh support mid-incident.

---

## Sizing, honestly

Wazuh's documented figures for a single-node deployment with 90 days of indexed
alerts:

| Agents | vCPU | RAM | Disk |
|---|---|---|---|
| 1–25 | 4 | 8 GiB | 50 GB |
| 26–50 | 8 | 8 GiB | 100 GB |
| 51–100 | 8 | 8 GiB | 200 GB |

These are Wazuh's *recommended* values; the page gives no separate minimums.
The installer defaults to **4 vCPU / 8 GiB / 80 GB** and refuses to build below
2 vCPU / 4 GiB, because an indexer that cannot hold its heap does not fail
loudly — it OOMs a shard, the dashboard goes blank for a time range, and the
alerts you needed are the ones that are missing.

Check the node has it to spare before you start. On a host already running
OPNsense, NPMplus, Zammad, MeshCentral and a row of WASP tenants, 8 GiB is not
a rounding error.

---

## What it builds

```
          internet
             │
      Comcast gateway
             │
        OPNsense (tispve)
   ┌─────────┼──────────────────────────────┐
   │         │                              │
 PROXY(10) SVCS(40)                    WP01..WP10 (101..110)
10.20.10.10  10.20.40.40                10.20.10x.10
 NPMplus  ►  SIEM  ◄───── 1514/1515 ───────  WASP tenants
             │                               (wazuh-agent in podman)
         dashboard 443
         API       55000
         indexer   9200 (localhost only)
```

- **Dashboard** reachable only through NPMplus, like every other service here.
  Never published directly.
- **Agents** connect inbound to 1514/tcp (events) and 1515/tcp (enrolment).
  This is plain TLS, not HTTP, so it cannot traverse WASP's Squid egress proxy
  — it needs its own firewall rule. See `opnsense/FIREWALL.md`.
- **Indexer** binds to localhost. There is no reason for 9200 to be reachable
  and every reason for it not to be.

---

## Prerequisites

Before running the installer:

1. **OPNsense rules and aliases** from `opnsense/FIREWALL.md` are in place.
   The installer checks reachability and will tell you which rule is missing,
   but it cannot add them for you.
2. **An Ubuntu 24.04 cloud image** on the node, or network access to fetch one.
3. **Storage** with the disk space from the table above, actually free.
4. **A DNS name** for the dashboard, resolving internally to the proxy
   (split-horizon — this site disables NAT reflection, so a public A record
   alone will not hairpin).

## Install

On the Proxmox node:

```sh
mkdir -p tiswazuh && cd tiswazuh &&
curl -fsSL https://github.com/ironveilsystems1/tiswazuh/archive/refs/heads/main.tar.gz | tar xz --strip-components=1 &&
bash install.sh
```

The installer prompts for everything, prints the plan, and waits for
confirmation before it writes. `--answers answers.env` replays a previous run
for fleet work.

Nothing is destructive until the plan is accepted. `./install.sh --plan` stops
after printing it.

---

## Branding

Branding is a directory, not a patch. `branding/tis/` holds the pack built for
Tomorrow's Internet Solutions; `branding/make-assets.py` regenerates every
asset from one master logo, including the dark-theme variants.

```sh
python3 branding/make-assets.py \
  --src branding/tis/src/logo-master.png \
  --out branding/tis --device-x 0.755
```

It derives the four slot sizes Wazuh asks for (300×70 app, health-check and
loading logos; 190×40 for PDF reports), a square mark for the header, and a
favicon — and checks each against Wazuh's 1 MB per-asset limit.

The dark-mode variants matter more than they look. Wazuh's dashboard has a dark
theme, and artwork whose text is near-black vanishes against it. The slot is
still "configured", the image still loads, and the header is simply empty.

To brand for a different client, copy the directory, drop in their master
artwork, re-run the generator, and point `BRAND_PACK` at it.

### What this does and does not claim

Wazuh ships these customisation settings deliberately, for exactly this use.
Applying your own logos to your own deployment is supported and intended.

It does not make the product yours. Wazuh is GPLv2 (agent and manager) and
Apache 2.0 (dashboard); the licence headers, `NOTICE.md` and the About screen's
attribution stay where they are. Tell clients you operate a managed Wazuh
platform, not that you wrote one. See `NOTICE.md`.

---

## Enrolling WASP tenants

Wazuh publishes no Alpine agent package, and WASP VMs are Alpine on musl.
Building the agent from source against musl is possible and unpleasant, and it
leaves every tenant carrying a toolchain.

WASP VMs already run podman. So the agent runs as a container:

```sh
# on the SIEM: prints the exact command and the password
siem-enroll.sh wp02-tispve

# on the WASP VM (10.31 or later); asks for the password
doas sh ./wasp-siem-agent.sh install --manager 10.20.40.40 --name wp02-tispve --version 4.14.12
```

`agent/wasp/wasp-siem-agent.sh` pins the image by digest, mounts the logs
read-only, opens the VM's own firewall to this one address, waits until the agent
is connected, sends a test event, and starts again after a reboot.

What it collects from each VM:

| Source | Why |
|---|---|
| `wasp-events.log` | every WASP security event: scans, vulnerabilities, sign-ins, updates, backups, configuration changes |
| `access.log`, `error.log` | requests, with the visitor's real address |
| `/var/log/messages` | connections the VM's firewall refused |
| File integrity on `wp-content` and `wp-config.php` | changes between WASP's own scans |

### And NPMplus

The proxy sees every site and service, the ones without an agent of their own
included. On the machine it runs on (Docker):

```sh
sh ./npmplus-siem-agent.sh install --manager 10.20.40.40 --version 4.14.12
```

It reads the access and error logs and watches the proxy's settings. It does not
restart NPMplus or CrowdSec, and is not given the certificates' keys. Firewall
rules: `opnsense/FIREWALL.md`.

### And the Proxmox host

What happens there happens to every site: a backup that fails, a disk that dies, somebody
deleting a guest. Here the agent is Wazuh's own Debian package, on the host itself:

```sh
sh ./pve-siem-agent.sh install --manager 10.20.40.40 --version 4.14.12
```

It is held at that version, so the host's own updates do not move it. The SIEM cannot run
commands through it. Other Debian and Ubuntu machines can use the same script with
`--group default`.

### And the firewall

OPNsense's own plugin: `opnsense/WAZUH-AGENT.md`.

`payload/rules/` carries rules for these, so a WASP tenant arrives
with useful alerts rather than a wall of unclassified events.

---

## Where things live on the VM

```
/etc/wazuh-dashboard/opensearch_dashboards.yml   branding: mark, loadingLogo
/usr/share/wazuh-dashboard/plugins/wazuh/public/assets/custom/images/
/var/ossec/etc/ossec.conf                        manager config
/var/ossec/etc/rules/wasp_rules.xml              fleet rules
/var/ossec/etc/rules/npmplus_rules.xml           reverse proxy rules (decoder: ../decoders/)
/var/ossec/etc/rules/proxmox_rules.xml           Proxmox host rules
/var/ossec/etc/rules/opnsense_rules.xml          firewall rules
/var/ossec/etc/shared/<group>/agent.conf         what each kind of machine sends
/opt/siem/                                       this payload, for re-runs
/root/siem-credentials.txt                       0600, generated passwords
```

## Tools on the VM

| | |
|---|---|
| `siem-validate.sh` | end-to-end check: services, ports, indexer health, branding applied, agents reporting |
| `siem-enroll.sh <name>` | print the enrolment command for one tenant |
| `siem-update.sh check\|apply <folder>` | bring this SIEM to a newer release of this repository, undone if a test fails |
| `siem-rules-test.sh` | does each kind of line raise the right alert |
| `siem-mail.sh setup` | email alerts through your mail server |
| `siem-retention.sh [days]` | how long alerts are kept (90) |
| `siem-brand.sh` | re-apply branding after a Wazuh upgrade, which overwrites it |
| `siem-health.sh` | one-line status, for cron and for the service desk |
| `siem-backup.sh` | config, rules, decoders and the filebeat/indexer settings |
| `siem-hive.sh` | create the WASP Hive's read-only API user and print its config block with the certificate pin |

`siem-brand.sh` exists because a Wazuh package upgrade replaces
`opensearch_dashboards.yml` and the plugin asset directory. Branding is not a
one-time step; it is a thing you re-apply, and it is better to have a command
for it than to rediscover the paths each time.

---

## WASP Hive

WASP does not install a Wazuh agent and never has. It does two other things,
and this repo is built to fit both:

1. **WASP emits.** Every security event is one JSON line in `wasp-events.log`,
   which the agent reads and `payload/rules/` rates by severity.
2. **WASP Hive consumes.** The Hive polls *this* manager's API read-only —
   `/agents`, `/syscheck/{agent}`, `/sca/{agent}` — to show agent status,
   file-integrity events and SCA results beside its own data.

```sh
siem-hive.sh setup      # creates hive-ro, prints the hive.conf block + pin
siem-hive.sh check
```

Two contracts the Hive imposes, both silent when broken:

- **The agent name must equal the WASP node name.** The Hive pairs them by
  name. A mismatch shows no Wazuh data for that VM and fails CIS 8.9/8.10,
  PCI DSS 10.5.1 and HIPAA 164.312(b) — those controls pass only when the
  manager reports the agent active, and a VM may not claim it for itself.
- **The certificate pin is checked before the password is sent.** Without it
  the Hive marks the connection unpinned in red. Re-run `siem-hive.sh pin`
  after any certificate change.

WASP's Hive connector is documented as *written against the documented Wazuh
4.x API, not yet tested against a live manager*. Standing this up is its first
real test, so expect to find something — the Hive shows the connector's last
error verbatim rather than failing silently, which is what makes that
survivable.

## Updating a running SIEM

On the SIEM, as root:

```sh
mkdir -p tiswazuh && cd tiswazuh &&
curl -fsSL https://github.com/ironveilsystems1/tiswazuh/archive/refs/heads/main.tar.gz | tar xz --strip-components=1
bash payload/bin/siem-update.sh check .
bash payload/bin/siem-update.sh apply .
```

The manager restarts once, for about a minute. Agents keep their events meanwhile.

## What Wazuh can do that is off here, and why

| Feature | Why |
|---|---|
| Active response (Wazuh blocks an address by itself) | CrowdSec does this at the proxy already. Two things that ban make a wrong ban hard to undo |
| Package list and vulnerability detection on WASP VMs | The agent runs in a container and would describe that. Alpine is not on Wazuh's list either. WASP scans the VM, its images and its plugins and sends what it finds |
| Benchmark checks (SCA) on WASP VMs | The same reason. On for the Proxmox host |
| VirusTotal | It sends file fingerprints of clients' sites to a third party. WASP compares the files with their published copies instead |
| Watching Docker or Podman | Whoever can read that socket controls the machine |

## The next Wazuh

5.0 came out on 15 December 2026. It **does not load rules and decoders written for 4.x**,
renames its folders, and is a new installation with the data moved over, not an upgrade.
On the day of such an upgrade every rule here would be silent. This repository stays on
4.14 and holds the packages until its rules are rewritten and tested.
[Release notes](https://documentation.wazuh.com/current/release-notes/release-5-0-0.html).

## What this does not do

- **Not a distributed cluster.** One node, one indexer. Past roughly 100 agents
  or 90 days of retention you want a real cluster, and this is not it.
- **Not a replacement for CrowdSec.** CrowdSec blocks at the edge; Wazuh
  records, correlates and reports.
- **Does not make the agent decision for you.** The container agent is the
  right answer for Alpine WASP tenants. For a Debian or Ubuntu guest, install
  the native package.
- **Does not certify anything clean.** It reports what its rules detect.

---

## Version

See `CHANGELOG.md`. The version is set in one place, `install.sh`, and is
printed by the installer, written to `/etc/siem-install/vars.sh`, and reported
by `siem-validate.sh` — so a diagnostic can always say which build produced it.

## Sources

- [Wazuh quickstart — install command, supported platforms, sizing](https://documentation.wazuh.com/current/quickstart.html)
- [Setting up custom branding](https://documentation.wazuh.com/current/user-manual/wazuh-dashboard/custom-branding.html)
- [wazuh/wazuh-agent container image](https://hub.docker.com/r/wazuh/wazuh-agent)
- [Wazuh 4.14 release notes](https://documentation.wazuh.com/4.14/release-notes/index-4x.html)
