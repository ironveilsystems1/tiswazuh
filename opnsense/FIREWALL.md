# OPNsense changes for the SIEM

What has to exist on the tispve firewall before the SIEM is useful. The
installer checks reachability and names the missing rule, but it cannot add
these for you.

Addresses below assume the defaults: SIEM on **10.20.40.40** in SVCS (VLAN 40),
NPMplus on **10.20.10.10** in PROXY (VLAN 10), WASP tenants on
**10.20.101.0/24 – 10.20.110.0/24**.

---

## The one that is easy to miss

Agent traffic is **plain TLS on 1514/tcp and 1515/tcp, not HTTP**. WASP
tenants reach the internet through a Squid egress proxy with an allowlist, and
that proxy cannot carry this. The agent needs:

1. an OPNsense rule permitting the tenant network to the SIEM, and
2. an allow in the tenant VM's own nftables output chain.

Miss either and the agent installs cleanly, registers nothing, and shows on the
SIEM as **Never connected** — which reads as an agent fault and is a firewall
rule. `wasp-siem-agent.sh` refuses to install without reachability for exactly
this reason.

---

## Aliases

| Alias | Type | Contents |
|---|---|---|
| `SIEM_HOST` | Host(s) | `10.20.40.40` |
| `SIEM_AGENT_PORTS` | Port(s) | `1514`, `1515` |
| `SIEM_MGMT_PORTS` | Port(s) | `22`, `443`, `55000` |
| `WP_NETS` | Network(s) | `10.20.101.0/24` … `10.20.110.0/24` |
| `HIVE_HOST` | Host(s) | the WASP Hive VM, if you run one |

`WP_NETS` may already exist as part of `SITE_NETS`. Reuse it rather than
adding a parallel list — two aliases that are meant to hold the same thing
drift, and the one you did not update is the one in the rule that matters.

---

## Rules

Sequence numbers follow the existing banding on this firewall (single
interface = 400000 band; the sequence only tiebreaks within a band).

### On each WP interface group — tenants to the SIEM

| Seq | Action | Proto | Source | Destination | Port | Description |
|---|---|---|---|---|---|---|
| 387 | pass | TCP | `WP_NETS` | `SIEM_HOST` | `SIEM_AGENT_PORTS` | Wazuh agent events and enrolment |

It must come **before** the rule that blocks traffic between networks.

### On PROXY — the dashboard, published like everything else

| Seq | Action | Proto | Source | Destination | Port | Description |
|---|---|---|---|---|---|---|
| 395 | pass | TCP | `NPM_HOST` | `SIEM_HOST` | `443` | NPMplus to the SIEM dashboard |
| 396 | pass | TCP | `NPM_HOST` | `SIEM_HOST` | `SIEM_AGENT_PORTS` | NPMplus's own Wazuh agent |

The dashboard is never published directly. It goes through NPMplus like
Zammad and MeshCentral, so it inherits the same certificate handling, the same
CrowdSec bouncer and the same access logging.

Give that host an access list in NPMplus: `10.20.1.0/24` and `100.64.0.0/10`, all
others denied. Not `10.0.0.0/8`: the client sites can reach the proxy too, and a
hacked site has no business at the SIEM's sign-in page.

The Proxmox host needs the same rule for its agent, from the address it uses towards the SIEM
(`ip route get 10.20.40.40` on the host shows it), unless it has an address in the SIEM's own network.

For the agent, the proxy's address must also be in the SIEM's agent networks: answer
`10.20.101.0-10.20.110.255,10.20.10.10` at install, or on a running SIEM add it to
`agent_nets` in `/etc/nftables.conf`, then `nft -f /etc/nftables.conf`.

### On MGMT — administration

| Seq | Action | Proto | Source | Destination | Port | Description |
|---|---|---|---|---|---|---|
| 398 | pass | TCP | `MGMT_LOCAL` | `SIEM_HOST` | `SIEM_MGMT_PORTS` | SSH, dashboard and API from management |

`10.20.1.254/32` must be in `MGMT_LOCAL` — NetBird masquerades remote
administration onto the routing peer's inside address, so that is the source
the SIEM actually sees, not the NetBird overlay address.

Over NetBird, `https://10.20.40.40` works as soon as the NetBird network covers it.
For the name to work there too, it must resolve to the **proxy's inside address**
(`10.20.10.10`), not the public one: with the public address the visit arrives
from the internet and the access list refuses it. A certificate for a name with an
inside address needs the DNS challenge.

### Egress

The SIEM needs outbound HTTPS to `packages.wazuh.com` for installation and
updates, and to Wazuh's CTI endpoints for vulnerability detection feeds. If
SVCS egress is restricted rather than open, allow 443 outbound from
`SIEM_HOST` before the build — the first-boot installer fetches packages and
fails plainly if it cannot.

---

## On the tenant VMs

`wasp-siem-agent.sh install` does this itself. By hand:

```sh
doas wp-hardening.sh siem-allow 10.20.40.40    # tcp/1514-1515 to this one address
doas wp-hardening.sh siem-status
```

It is kept across reboots. Do not use `egress-allow 1514`: that opens the port to
every address.

---

## If you run a WASP Hive

The Hive polls this manager's API read-only, and it is the Hive's single
outbound connection. It needs:

| Seq | Action | Proto | Source | Destination | Port | Description |
|---|---|---|---|---|---|---|
| 399 | pass | TCP | `HIVE_HOST` | `SIEM_HOST` | `55000` | WASP Hive read-only Wazuh API |

and the Hive's address in the SIEM's own nftables `mgmt_nets` set — add it to
`MGMT_CIDR` at build time, or edit `/etc/nftables.conf` on the SIEM afterwards.

On the SIEM, `siem-hive.sh setup` creates the read-only API user, assigns the
built-in `readonly` role, and prints the exact `hive.conf` block including the
certificate SHA256 the Hive pins.

**Two failure modes worth knowing before they happen:**

- The Hive checks the certificate pin **before** sending the password. Without
  a pin the connection is encrypted but not authenticated and the Hive marks
  it unpinned in red. Re-run `siem-hive.sh pin` after any certificate change.
- The Hive pairs a Wazuh agent to a WASP VM **by name**. If the agent name
  does not match the node name exactly, that VM shows no Wazuh data and CIS
  8.9/8.10, PCI DSS 10.5.1 and HIPAA 164.312(b) fail — those controls pass
  only when the manager reports the agent active, and a VM is not allowed to
  claim it for itself.

---

## Split-horizon DNS

NAT reflection is disabled on this firewall, so an internal client resolving
the dashboard's public name gets the public address and cannot hairpin. Add an
Unbound host override:

| Host | Domain | Type | Value |
|---|---|---|---|
| `siem` | `tomorrowssolutions.com` | A | `10.20.10.10` |

That is the **proxy's** address, not the SIEM's — internal clients reach the
dashboard the same way external ones do, through NPMplus. Leave PTR unticked.

---

## Verifying

From a WASP tenant:

```sh
nc -zv 10.20.40.40 1515      # enrolment
nc -zv 10.20.40.40 1514      # events
```

From the SIEM, after enrolling one:

```sh
/var/ossec/bin/agent_control -l
```

`Active` is what you want. `Never connected` means 1514/tcp is still blocked
somewhere between the two, and the agent is reporting that honestly.
