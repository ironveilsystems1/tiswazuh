#!/bin/sh
# =============================================================================
# wasp-siem-agent.sh — run the Wazuh agent on an Alpine WASP tenant
# =============================================================================
#   wasp-siem-agent.sh install --manager IP --name NAME [--group G] --password P
#   wasp-siem-agent.sh status
#   wasp-siem-agent.sh logs
#   wasp-siem-agent.sh upgrade            re-pull the pinned tag, keep the key
#   wasp-siem-agent.sh remove
#
# WHY A CONTAINER
#
# Wazuh publishes no Alpine agent package. Building from source against musl
# is possible and unpleasant, and it leaves a C toolchain installed on every
# tenant — on hosts whose whole design is to carry as little as possible.
# WASP tenants already run podman, so the agent runs the same way everything
# else on them does.
#
# Host networking, deliberately: with a bridge the manager records the
# container's address, every tenant looks like 10.88.0.x, and the agent list
# becomes useless at exactly the moment you need it.
#
# Log paths are bind-mounted READ-ONLY under /host. The collection config
# itself lives on the manager, in the shared config for group 'wasp', so
# adding a log source is one edit there rather than ten here.
# =============================================================================
set -eu

IMAGE_REPO="docker.io/wazuh/wazuh-agent"
IMAGE_TAG="4.14"
CTR="wazuh-agent"
PINFILE="/etc/wasp-siem-agent.digest"
WP_ROOT="/home/wpuser/wp"

say()  { printf '  %s\n' "$*"; }
ok()   { printf '  ok    %s\n' "$*"; }
warn() { printf '  WARN  %s\n' "$*"; }
die()  { printf '  FAIL  %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run with doas or as root"
command -v podman >/dev/null 2>&1 || die "podman is not installed; this is not a WASP tenant"

MANAGER=""; NAME=""; GROUP="wasp"; PASSWORD=""; FORCE_NET=0
CMD="${1:-}"; [ $# -gt 0 ] && shift
while [ $# -gt 0 ]; do
  case "$1" in
    --manager)  MANAGER="${2:-}"; shift 2 ;;
    --name)     NAME="${2:-}"; shift 2 ;;
    --group)    GROUP="${2:-}"; shift 2 ;;
    --password) PASSWORD="${2:-}"; shift 2 ;;
    --skip-reachability-check) FORCE_NET=1; shift ;;
    *) die "unknown option: $1" ;;
  esac
done

# ── install ──────────────────────────────────────────────────────────────────
do_install() {
  [ -n "$MANAGER" ]  || die "--manager is required"
  [ -n "$NAME" ]     || die "--name is required"
  [ -n "$PASSWORD" ] || die "--password is required (siem-enroll.sh prints it)"

  # Reachability first. An agent installed where it cannot reach the manager
  # registers nothing, logs a connection error nobody is tailing, and shows up
  # on the manager as "Never connected" — which reads as an agent fault and is
  # a firewall rule. Refusing here puts the real cause in front of the person
  # who can fix it.
  if [ "$FORCE_NET" = 0 ]; then
    for p in 1515 1514; do
      if command -v nc >/dev/null 2>&1; then
        nc -z -w 5 "$MANAGER" "$p" 2>/dev/null \
          || die "cannot reach ${MANAGER}:${p}.
        This is plain TLS, not HTTP, so WASP's Squid egress proxy does not
        carry it. Two things are needed:
          1. On this tenant:  doas wp-hardening.sh egress-allow 1514 tcp
                              doas wp-hardening.sh egress-allow 1515 tcp
          2. An OPNsense rule for this network to ${MANAGER} on 1514,1515/tcp.
        WASP's egress-allow opens the PORT, not the destination, so the
        OPNsense rule is what keeps the tenant limited to this manager.
        See opnsense/FIREWALL.md.
        Re-run with --skip-reachability-check to install anyway."
      fi
    done
    ok "manager reachable on 1514 and 1515"
  fi

  # Pin on first install, reuse the pin afterwards. A tag moves; an agent that
  # silently changed version between two tenants is a difference you discover
  # while comparing their behaviour, not before.
  if [ -s "$PINFILE" ]; then
    IMAGE=$(cat "$PINFILE")
    say "using the pinned image recorded at first install"
  else
    podman pull "${IMAGE_REPO}:${IMAGE_TAG}" >/dev/null || die "could not pull ${IMAGE_REPO}:${IMAGE_TAG}"
    IMAGE=$(podman image inspect "${IMAGE_REPO}:${IMAGE_TAG}" \
              --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}' 2>/dev/null)
    [ -n "$IMAGE" ] || IMAGE="${IMAGE_REPO}:${IMAGE_TAG}"
    printf '%s\n' "$IMAGE" > "$PINFILE"
    chmod 600 "$PINFILE"
  fi
  ok "image ${IMAGE}"

  podman rm -f "$CTR" >/dev/null 2>&1 || true

  # Named volumes for the stateful parts only. /var/ossec/etc carries
  # client.keys, which is the agent's identity: lose it and the manager sees a
  # new agent and the old one goes stale. Podman populates an empty named
  # volume from the image, so a first run still gets the shipped defaults.
  #
  # The trade-off, stated because it bites later: a new image's ossec.conf
  # will not replace the one in the volume. That is tolerable here because the
  # collection config comes from the manager's shared group config, not from
  # the local file. 'remove' deletes the volumes if you want a clean slate.
  podman volume create wazuh-agent-etc   >/dev/null 2>&1 || true
  podman volume create wazuh-agent-queue >/dev/null 2>&1 || true

  set -- \
    --name "$CTR" \
    --network host \
    --restart always \
    --cap-drop ALL \
    --cap-add DAC_READ_SEARCH \
    --security-opt no-new-privileges \
    -e WAZUH_MANAGER="$MANAGER" \
    -e WAZUH_REGISTRATION_SERVER="$MANAGER" \
    -e WAZUH_AGENT_NAME="$NAME" \
    -e WAZUH_AGENT_GROUP="$GROUP" \
    -e WAZUH_REGISTRATION_PASSWORD="$PASSWORD" \
    -v wazuh-agent-etc:/var/ossec/etc \
    -v wazuh-agent-queue:/var/ossec/queue

  # Mounted read-only, and only what the shared agent.conf actually reads.
  # DAC_READ_SEARCH is kept because the log files are owned by uid 33 inside
  # WASP's own layout and the agent runs as root in the container; everything
  # else is dropped.
  [ -d "${WP_ROOT}/logs" ] && set -- "$@" -v "${WP_ROOT}/logs:/host/wp/logs:ro"
  [ -d "${WP_ROOT}/html" ] && set -- "$@" -v "${WP_ROOT}/html:/host/html:ro"
  [ -f /var/log/wp-install.log ] && set -- "$@" -v "/var/log/wp-install.log:/host/wp-install.log:ro"
  if [ -d /var/log/crowdsec ]; then
    set -- "$@" -v "/var/log/crowdsec:/host/crowdsec:ro"
  else
    # Expected on this fleet: CrowdSec enforcement is upstream by design, so a
    # tenant has no local engine and no local log. Said out loud so its absence
    # is not later read as a broken mount.
    say "no local CrowdSec log — enforcement is upstream on this fleet, so this is expected"
  fi

  podman run -d "$@" "$IMAGE" >/dev/null || die "podman run failed"
  ok "container ${CTR} started as ${NAME} in group ${GROUP}"

  # OpenRC, because --restart always only covers podman restarting it, not the
  # VM booting. WASP VMs reboot for kernel updates like anything else.
  if command -v rc-update >/dev/null 2>&1; then
    cat > /etc/init.d/wazuh-agent <<'RC'
#!/sbin/openrc-run
description="Wazuh agent (podman)"
depend() { need podman; after net; }
start()  { ebegin "Starting wazuh-agent"; podman start wazuh-agent >/dev/null 2>&1; eend $?; }
stop()   { ebegin "Stopping wazuh-agent"; podman stop -t 20 wazuh-agent >/dev/null 2>&1; eend $?; }
status() { podman ps --filter name=wazuh-agent --format '{{.Status}}'; }
RC
    chmod 0755 /etc/init.d/wazuh-agent
    rc-update add wazuh-agent default >/dev/null 2>&1 || true
    ok "OpenRC service registered — survives a reboot"
  fi

  say ""
  say "Give it 30-60 s, then confirm ON THE SIEM:"
  say "  /var/ossec/bin/agent_control -l | grep ${NAME}"
  say "It should read Active. 'Never connected' means 1514/tcp, not the agent."
}

do_status() {
  podman ps -a --filter "name=${CTR}" --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}' || true
  say ""
  podman exec "$CTR" /var/ossec/bin/agent_control -i 000 2>/dev/null \
    || podman exec "$CTR" sh -c 'cat /var/ossec/var/run/wazuh-agentd.state 2>/dev/null' 2>/dev/null \
    || warn "the agent is not answering; try: wasp-siem-agent.sh logs"
}

do_logs()    { podman logs --tail 80 "$CTR"; }

do_upgrade() {
  [ -s "$PINFILE" ] || die "no recorded pin; re-run install"
  say "The pin is deliberate. To move version, edit ${PINFILE} or delete it and re-run install."
  podman pull "$(cat "$PINFILE")" >/dev/null && podman restart "$CTR" >/dev/null
  ok "re-pulled the pinned image and restarted"
}

do_remove() {
  podman rm -f "$CTR" >/dev/null 2>&1 || true
  rc-update del wazuh-agent default >/dev/null 2>&1 || true
  rm -f /etc/init.d/wazuh-agent
  say "Volumes kept, so a re-install keeps this agent's identity."
  say "To discard it too:  podman volume rm wazuh-agent-etc wazuh-agent-queue"
  say "Then remove the record on the SIEM:  /var/ossec/bin/manage_agents"
  ok "agent removed from this tenant"
}

case "$CMD" in
  install) do_install ;;
  status)  do_status ;;
  logs)    do_logs ;;
  upgrade) do_upgrade ;;
  remove)  do_remove ;;
  *) sed -n '3,9p' "$0"; exit 2 ;;
esac
