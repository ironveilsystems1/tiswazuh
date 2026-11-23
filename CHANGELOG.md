# Changelog

Versions follow the same informal `MAJOR.MINOR` scheme as the other IronVeil
tooling. The version is set in one place, `install.sh`, and is written to
`/etc/siem-install/vars.sh` on the guest so a diagnostic can always say which
build produced it.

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
