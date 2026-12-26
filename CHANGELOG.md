# Changelog

Versions follow the same informal `MAJOR.MINOR` scheme as the other IronVeil
tooling. The version is set in one place, `install.sh`, and is written to
`/etc/siem-install/vars.sh` on the guest so a diagnostic can always say which
build produced it.

## 1.6 — the machines under the sites

- **The Proxmox host reports**, with `agent/proxmox/pve-siem-agent.sh`: failed backups,
  failing disks, sign-ins and password guessing, a shell opened from the web page, guests
  deleted or rolled back, and changes to users, permissions, firewall, storage and who can
  sign in with a key. Wazuh also lists its packages with known flaws and checks its settings
  against the CIS benchmark for Debian.
- **The firewall reports**, with OPNsense's own plugin: sign-ins, repeated failures and
  every saved change. How: `opnsense/WAZUH-AGENT.md`.
- **Alerts only a SIEM can give:** one address locked out three times in an hour, counted
  across all sites; a machine that stopped reporting; malware, with the site and the file
  in the headline; a site's weekly proof that its backup restores (WASP 10.66).
- **A running SIEM can be updated**: `siem-update.sh check`, then `apply`. Rules used to
  be copied by hand. It checks them, restarts the manager once, tests every kind of line,
  and puts the old ones back if anything is wrong.
- Not Wazuh 5.0, released on 15 December 2026: it does not load rules written for 4.x.
  See README, "The next Wazuh".
- The new rules have been checked against the wording in Proxmox's and OPNsense's source
  and lines from a real Proxmox host. They have not run in a Wazuh manager yet; the first
  `siem-update.sh apply` does that and undoes itself if one is wrong.

## 1.5 — the reverse proxy reports too

Installed on the first real fleet: six WASP sites and the NPMplus in front of them.

- **An agent for NPMplus**, `agent/npmplus/npmplus-siem-agent.sh`. The proxy sees every
  site and service behind it, the ones without an agent included. It runs beside
  NPMplus in Docker and restarts nothing.
- **Alerts from the proxy**: attacks its CrowdSec request filter refused, addresses
  that probe or keep trying after a ban, a site that stops answering, and changed
  proxy settings. Single 404s and bans raise no alert.
- NPMplus's access log has a format of its own, which Wazuh takes for the Zeus web
  server's. The agent marks each line, and a decoder reads it.
- The proxy's address belongs in the agent networks, and OPNsense needs a rule for
  1514-1515 from it. Both are in `opnsense/FIREWALL.md`, with how to use the dashboard
  over NetBird.
- Measured: a WASP VM is connected in about 65 seconds, and its agent uses 23 to 30 MB of
  memory. The SIEM used 3 of its 8 GB with seven agents.

## 1.4 — file changes where you look for them

- **WASP's file-change alerts were missing from the file integrity pages.** Those
  pages show alerts in the group `syscheck`, and a rule does not inherit the group
  of the rule it extends. The alerts were there, under the general events only.
- IPv6 neighbour and router messages dropped by a VM's firewall raise no alert.
- Version 5.0 is a new deployment, not an upgrade, and does not load these rules. This
  installer stays on 4.14; do not follow the dashboard's "new release" notice.

## 1.3 — what the first real install found

Built with 1.2 on a Proxmox node, with a WASP 10.63 VM connected to it. 12 sample
lines each raise the right alert, and `siem-validate.sh` passes 20 of 20.

- **The build stopped at the disk**: the name `raid5-ssd:vm-105-disk-1` was cut at
  the colon.
- **Branding stopped the install** on Wazuh 4.14.12, which no longer has the
  `custom` folder beforehand.
- **The login page still showed Wazuh's logo and blue background.** It has settings
  of its own. It now has the pack's logo, `login-bg.svg` and button colour, and
  `siem-brand.sh status` checks that page.
- **Events written while an agent restarts were lost**, the minutes around a reboot
  included. The agent now carries on where it stopped.
- Wazuh's installer prints the admin password, and it went into
  `/var/log/siem-install.log`. It is masked, and the log is 0600.
- `wasp-siem-agent.sh`: waits until the VM's events are being read before it sends
  the test event; no longer grades its own container against a CIS benchmark on
  first start; says what to do when the SIEM refuses a name still in use.
- The download command no longer needs `git`, which Proxmox does not have.

## 1.2 — made to finish, and to collect what WASP writes

Read against Wazuh 4.14's own code before a first real install. 1.1 could not
have completed one.

**Would have stopped or broken the install**

- The payload went into the wrong partition: Ubuntu 24.04 has a separate `/boot`
  after the root filesystem, and the last ext4 partition was taken. The root is
  now recognised by what is on it.
- `wazuh-logtest -t` does not exist, so the rule check always failed.
  `wazuh-analysisd -t` is the right command.
- The Wazuh packages were blocked from apt before they were installed. They are
  held afterwards instead.
- The agent image tag `4.14` was never published. A full version is required,
  `siem-enroll.sh` prints the right one, and the digest is pinned.
- The agent was told the manager's address under a name the image does not read
  (`WAZUH_MANAGER`; it is `WAZUH_MANAGER_SERVER`), so it could never connect. It
  also lacked the rights its start-up needs.

**Would have looked fine and not worked**

- **A step that failed was passed over**, and its stage marked done.
- **Old alerts were never deleted.** The policy asked for a rollover, which fails
  on Wazuh's daily indices and leaves them stuck. Alerts are now deleted after 90
  days, and `siem-validate.sh` checks that every index follows the policy.
- **Tenants in the middle of the address range were refused**: the range
  `10.20.101.0/24-10.20.110.0/24` was read as those two networks only. Ranges are
  written `10.20.101.0-10.20.110.255` and checked.
- **WASP's event log was not collected.** `wasp-events.log` (WASP 10.31+) is now
  the main source, with a rule for each severity. Rules for lines that never
  appear (AH01569, the build log, a CrowdSec log that does not exist) are gone.
- The hourly disk warning never ran: `%` has a meaning of its own in a crontab.
- `siem-health.sh` and `siem-validate.sh` counted the manager itself as an active
  agent, so "no agent is connected" was never said.
- The command printed for Debian and Ubuntu servers installed a whole second SIEM
  on them. It installs the agent now.

**New**

- `siem-rules-test.sh`: sends a sample of each kind of WASP line through the
  running manager and checks which rule answers. It runs at install.
- `siem-mail.sh setup`: email alerts through your mail server.
- File changes during an update are rated low; the same change with no update
  running is rated high.
- Opening a wp-admin page is a record (level 3), not an alarm (it was level 12).
- The agent opens the VM's own firewall to the one SIEM address, asks for the
  password without showing it, waits until it is connected, and sends a test event.
- The installer refuses an address another machine already answers on, and no
  longer holds up the VM's boot while Wazuh installs.
- The agent no longer reports its own container's packages and settings as the VM's.

## 1.1 — aligned to WASP 10.28

Built after reading how WASP actually handles Wazuh, rather than assuming.
WASP never installs an agent; it **emits** to syslog for a Wazuh rule to pick
up, and **WASP Hive** consumes the manager's API read-only. This release makes
1.0 fit that, and fixes three places where it did not.

- **Collects `/var/log/messages`.** WASP's `wasp_integrity` results, Hive
  report failures, secret rotations and egress drops all land there via
  `logger -t wasp-*`. 1.0 collected Apache, the install log and CrowdSec and
  missed the one file carrying WASP's own documented integration.
- **Rules for `wasp_integrity`.** WASP's README calls a rule on `result=FAIL`
  "the whole integration". Added, with `SKIP` at level 5 rather than 3 because
  it names the components checksums cannot cover — which is precisely where
  FIM has to take over, and a SKIP nobody reads is a gap nobody knows about.
- **Rules for the Hive's own fail-closed.** A Hive certificate pin mismatch
  makes a VM withhold its report; nothing else announces that the fleet
  console has stopped hearing from it.
- **`siem-hive.sh`** creates the `hive-ro` API user, assigns the built-in
  `readonly` role, and prints the `hive.conf` block with the certificate
  SHA256. The Hive checks that pin before sending the password.
- **Agent name must equal the WASP node name**, now said at the point the name
  is chosen. The Hive pairs them by name, and a mismatch fails CIS 8.9/8.10,
  PCI DSS 10.5.1 and HIPAA 164.312(b) silently.
- **Corrected the tenant-side egress instruction.** 1.0 said to write
  `/etc/nftables.d/50-siem-agent.nft`, which is not WASP's mechanism. It is
  `wp-hardening.sh egress-allow <port> tcp`, persisted to
  `/etc/wp-install/egress-extra.nft`. Noted that it opens the port and not the
  destination, so the OPNsense rule is the only thing scoping it.
- Firewall doc covers the Hive: 55000/tcp, and the Hive in `mgmt_nets`.

## 1.0 — first release

Builds a single-node Wazuh 4.14 SIEM as a Proxmox VM, branded, with WASP
tenant enrolment.

### Base and build

- **Ubuntu 24.04 LTS**, not Debian. Wazuh 4.14's supported platforms are
  Amazon Linux, CentOS Stream, RHEL and Ubuntu; Debian is absent from that
  list, and the community-scripts LXC runs it anyway.
- **A VM, not a container.** The indexer needs `vm.max_map_count`, memlock and
  ulimit settings that in an LXC are the *host's*, inherited by every other
  guest. A SIEM also should not share a kernel with what it watches.
- **Offline payload inject** over `qemu-nbd` before first boot, so the VM comes
  up configured without the Proxmox host needing a route to the service VLAN —
  which on a segmented site is the normal state when standing one up.
- Base image checksum is verified against upstream `SHA256SUMS`, and a build
  that could not verify records `UNVERIFIED_IMAGE=1` where `siem-validate.sh`
  reports it.
- `--plan` prints everything and writes nothing. Answers are saved to a 0600
  file so the next tenant is a replay.

### Running it

- `balloon=0`. Ballooning reclaims memory the indexer's JVM believes it holds;
  the symptom is shard failure that looks like a Wazuh fault and is a
  hypervisor setting.
- Wazuh components are pinned out of unattended upgrades. An indexer that
  upgrades itself at 06:00 and fails a bootstrap check is an outage nobody is
  awake for.
- Index retention: rollover at 20 GB or one day, delete at 90 days — matched
  to the disk size the sizing table produced. Changing one without the other
  is how a correctly-sized VM runs out of space.
- Hourly disk guard. The indexer goes read-only near its flood-stage watermark
  and simply stops showing new alerts; nothing announces it.

### Branding

- Pluggable packs under `branding/`. `make-assets.py` derives every slot size
  Wazuh asks for from one master logo, builds the dark-theme variants, and
  checks each asset against Wazuh's 1 MB limit.
- Dark-mode variants are generated rather than optional. Artwork whose text is
  near-black vanishes against the dark theme while still "loading" correctly.
- `siem-brand.sh` is a command, not an install step, because a Wazuh package
  upgrade replaces `opensearch_dashboards.yml` and the plugin asset directory.
- `siem-brand.sh status` fetches an asset over HTTP rather than reading the
  config. A path typo produces a correct-looking config and a blank header,
  and only a fetch tells those apart. `siem-validate.sh` calls the same code,
  so the check and the fix cannot disagree.

### WASP tenants

- Agent runs as a **podman container** from `wazuh/wazuh-agent`. Wazuh ships no
  Alpine package and building against musl leaves a toolchain on every tenant.
  Host networking, so the agent reports the tenant's address rather than a
  container IP.
- Collection is defined once in `/var/ossec/etc/shared/wasp/agent.conf`, not
  per host, so enrolling a tenant by name and group is the whole job.
- Rules shipped for what this fleet actually produces: the `AH01569`
  mod_remoteip rejection that silently locks administrators out, file
  integrity on `mu-plugins` (where this fleet's one confirmed compromise was
  found), PHP renamed to a non-executing extension, and CrowdSec decisions
  recorded for correlation rather than re-enforced.
