#!/bin/sh
# =============================================================================
# wasp-siem-agent.sh — run the Wazuh agent on an Alpine WASP tenant
# =============================================================================
#   wasp-siem-agent.sh install --manager IP [--name NAME] [--group G]
#                              --version V         asks for the enrolment password
#   wasp-siem-agent.sh status
#   wasp-siem-agent.sh logs
#   wasp-siem-agent.sh test               send one test event
#   wasp-siem-agent.sh upgrade --version V   keeps the agent's identity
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
IMAGE_TAG=""            # a full version (4.14.12). Wazuh publishes no "4.14" tag.
CTR="wazuh-agent"
PINFILE="/etc/wasp-siem-agent.digest"
CONFDIR="/etc/wasp-siem-agent"
WP_ROOT="/home/wpuser/wp"

say()  { printf '  %s\n' "$*"; }
ok()   { printf '  ok    %s\n' "$*"; }
warn() { printf '  WARN  %s\n' "$*"; }
die()  { printf '  FAIL  %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run with doas or as root"
command -v podman >/dev/null 2>&1 || die "podman is not installed; this is not a WASP tenant"

MANAGER=""; NAME="$(hostname)"; GROUP="wasp"; PASSWORD=""; FORCE_NET=0
CMD="${1:-}"; [ $# -gt 0 ] && shift
while [ $# -gt 0 ]; do
  case "$1" in
    --manager)  MANAGER="${2:-}"; shift 2 ;;
    --name)     NAME="${2:-}"; shift 2 ;;
    --group)    GROUP="${2:-}"; shift 2 ;;
    --password) PASSWORD="${2:-}"; shift 2 ;;
    --version)  IMAGE_TAG="${2:-}"; shift 2 ;;
    --skip-reachability-check) FORCE_NET=1; shift ;;
    *) die "unknown option: $1" ;;
  esac
done

# ── install ──────────────────────────────────────────────────────────────────
do_install() {
  [ -n "$MANAGER" ]  || die "--manager is required"
  [ -n "$NAME" ]     || die "--name is required"
  case "$NAME" in *[!A-Za-z0-9._-]*) die "a name may hold only letters, digits, dot, underscore and hyphen" ;; esac
  [ -s "$PINFILE" ] || case "$IMAGE_TAG" in
    [0-9]*.[0-9]*.[0-9]*) : ;;
    *) die "--version is required, e.g. 4.14.12: never newer than the manager (siem-enroll.sh prints it)" ;;
  esac
  # Typed or piped, so it is not left in the shell's history or in ps.
  if [ -z "$PASSWORD" ]; then
    if [ -t 0 ]; then printf '  Enrolment password (not shown): '; stty -echo; IFS= read -r PASSWORD || true; stty echo; echo
    else IFS= read -r PASSWORD || true; fi
  fi
  [ -n "$PASSWORD" ] || die "no enrolment password (it is on the SIEM: /root/siem-credentials.txt)"

  # Reachability first. An agent installed where it cannot reach the manager
  # registers nothing, logs a connection error nobody is tailing, and shows up
  # on the manager as "Never connected" — which reads as an agent fault and is
  # a firewall rule. Refusing here puts the real cause in front of the person
  # who can fix it.
  # The VM's own firewall: tcp/1514-1515 to this one address, kept across
  # reboots. (WASP 10.31+. egress-allow, which 1.1 used, opens a port to everyone.)
  if command -v wp-hardening.sh >/dev/null 2>&1; then
    wp-hardening.sh siem-allow "$MANAGER" >/dev/null 2>&1 \
      && ok "this VM's firewall lets it reach ${MANAGER} on 1514-1515" \
      || warn "wp-hardening.sh siem-allow ${MANAGER} failed; WASP 10.31 or later has it"
  fi
  if [ "$FORCE_NET" = 0 ]; then
    for p in 1515 1514; do
      nc -z -w 5 "$MANAGER" "$p" 2>/dev/null || die "cannot reach ${MANAGER}:${p}.
        This VM's own firewall was opened above, so look at the network's:
        it needs a rule from this VM to ${MANAGER} on 1514-1515/tcp
        (opnsense/FIREWALL.md), and this address in the SIEM's agent networks."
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
    [ -n "$IMAGE" ] || die "the pulled image has no digest to pin"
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
  # The agent's own config, copied in at each start. Only how to reach the
  # manager: what to collect comes from the manager's group config. The image's
  # own file would grade the container as if it were this VM until that arrives.
  mkdir -p "$CONFDIR/etc"
  cat > "$CONFDIR/etc/ossec.conf" <<'CONF'
<ossec_config>
  <client>
    <server>
      <address>CHANGE_MANAGER_IP</address>
      <port>CHANGE_MANAGER_PORT</port>
      <protocol>tcp</protocol>
    </server>
    <notify_time>20</notify_time>
    <time-reconnect>60</time-reconnect>
    <auto_restart>yes</auto_restart>
    <enrollment>
      <enabled>yes</enabled>
      <manager_address>CHANGE_ENROLL_IP</manager_address>
      <port>CHANGE_ENROLL_PORT</port>
      <agent_name>CHANGE_AGENT_NAME</agent_name>
      <groups>CHANGE_AGENT_GROUP</groups>
      <authorization_pass_path>etc/authd.pass</authorization_pass_path>
    </enrollment>
  </client>
  <rootcheck><disabled>yes</disabled></rootcheck>
  <sca><enabled>no</enabled></sca>
  <wodle name="syscollector"><disabled>yes</disabled></wodle>
  <active-response><disabled>yes</disabled></active-response>
</ossec_config>
CONF
  podman volume create wazuh-agent-etc   >/dev/null 2>&1 || true
  podman volume create wazuh-agent-queue >/dev/null 2>&1 || true

  # As a podman secret, so 'podman inspect' does not show it.
  podman secret rm wazuh-enrol >/dev/null 2>&1 || true
  printf '%s' "$PASSWORD" | podman secret create wazuh-enrol - >/dev/null || die "could not store the enrolment password"

  # CHOWN, FOWNER, DAC_OVERRIDE, SETUID and SETGID are what the image's start-up
  # needs to hand its files to its own user; KILL, to stop its own processes.
  set -- \
    --name "$CTR" \
    --network host \
    --restart always \
    --cap-drop ALL \
    --cap-add DAC_READ_SEARCH,CHOWN,FOWNER,DAC_OVERRIDE,SETUID,SETGID,KILL \
    --memory 256m --pids-limit 200 \
    --security-opt no-new-privileges \
    -e WAZUH_MANAGER_SERVER="$MANAGER" \
    -e WAZUH_REGISTRATION_SERVER="$MANAGER" \
    -e WAZUH_AGENT_NAME="$NAME" \
    -e WAZUH_AGENT_GROUP="$GROUP" \
    --secret wazuh-enrol,type=env,target=WAZUH_REGISTRATION_PASSWORD \
    -v "$CONFDIR:/wazuh-config-mount:ro" \
    -v wazuh-agent-etc:/var/ossec/etc \
    -v wazuh-agent-queue:/var/ossec/queue

  # Read-only, and only what the shared agent.conf reads. /var/log is mounted as
  # a folder: syslog replaces the file when it rotates, and a mounted file would
  # go on showing the old one.
  [ -d "${WP_ROOT}/logs" ] || die "no ${WP_ROOT}/logs: is this a WASP VM?"
  [ -f "${WP_ROOT}/logs/wasp-events.log" ] || warn "no wasp-events.log yet: it needs WASP 10.31 or later"
  set -- "$@" -v "${WP_ROOT}/logs:/host/wp/logs:ro" -v /var/log:/host/log:ro
  [ -d "${WP_ROOT}/html" ] && set -- "$@" -v "${WP_ROOT}/html:/host/html:ro"

  podman run -d "$@" "$IMAGE" >/dev/null || die "podman run failed"
  ok "container ${CTR} started as ${NAME} in group ${GROUP}"

  # OpenRC, because --restart always only covers podman restarting it, not the
  # VM booting. WASP VMs reboot for kernel updates like anything else.
  if command -v rc-update >/dev/null 2>&1; then
    cat > /etc/init.d/wazuh-agent <<'RC'
#!/sbin/openrc-run
description="Wazuh agent (podman)"
depend() { need net; after wp-container; }
start()  { ebegin "Starting wazuh-agent"; podman start wazuh-agent >/dev/null 2>&1; eend $?; }
stop()   { ebegin "Stopping wazuh-agent"; podman stop -t 20 wazuh-agent >/dev/null 2>&1; eend $?; }
status() { podman ps --filter name=wazuh-agent --format '{{.Status}}'; }
RC
    chmod 0755 /etc/init.d/wazuh-agent
    rc-update add wazuh-agent default >/dev/null 2>&1 || true
    ok "OpenRC service registered — survives a reboot"
  fi

  # Wait for the answer instead of describing where to look for it.
  i=0
  while [ $i -lt 24 ]; do
    [ "$(_state)" = connected ] && _reading && {
      ok "connected to ${MANAGER} as ${NAME}, and reading this VM's events"; sleep 3; do_test; return 0; }
    i=$((i+1)); sleep 5
  done
  [ "$(_state)" = connected ] && die "connected, but not reading wasp-events.log: does the group '${GROUP}' exist on the manager?"
  if podman exec "$CTR" grep -q 'Duplicate agent name' /var/ossec/logs/ossec.log 2>/dev/null; then
    die "the SIEM already has an agent called ${NAME} that was connected within the last hour, and will not
        let another take its name. If this VM was rebuilt, remove the old record on the SIEM:
          /var/ossec/bin/manage_agents -l      (find its number)
          /var/ossec/bin/manage_agents -r <number>
        then:  rc-service wazuh-agent restart"
  fi
  podman logs --tail 15 "$CTR" 2>&1 | sed 's/^/    /'
  die "the agent started but did not connect in two minutes; its last lines are above"
}

# The manager's config has arrived and the event file is open. Before that, an
# event written now would be missed.
_reading() { podman exec "$CTR" grep -q "Analyzing file: '/host/wp/logs/wasp-events.log'" /var/ossec/logs/ossec.log 2>/dev/null; }

_state() { podman exec "$CTR" sed -n "s/^status='\(.*\)'/\1/p" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null; }

# One event through the whole path. Look for the id on the dashboard.
do_test() {
  if command -v wasp-event.sh >/dev/null 2>&1; then wasp-event.sh test | sed 's/^/  /'
  else warn "wasp-event.sh is missing: WASP 10.31 or later has it"; fi
}

do_status() {
  podman ps -a --filter "name=${CTR}" --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}' || true
  say ""
  st=$(_state)
  [ "$st" = connected ] && ok "connected" || { warn "state: ${st:-not running}. Try: wasp-siem-agent.sh logs"; return 1; }
}

do_logs()    { podman logs --tail 80 "$CTR"; }

# Keeps the agent's identity (its volumes). The manager is upgraded first.
do_upgrade() {
  case "$IMAGE_TAG" in [0-9]*.[0-9]*.[0-9]*) : ;; *) die "upgrade --version X.Y.Z (not newer than the manager)" ;; esac
  MANAGER=$(podman inspect "$CTR" --format '{{range .Config.Env}}{{println .}}{{end}}' | sed -n 's/^WAZUH_MANAGER_SERVER=//p')
  NAME=$(podman inspect "$CTR" --format '{{range .Config.Env}}{{println .}}{{end}}' | sed -n 's/^WAZUH_AGENT_NAME=//p')
  GROUP=$(podman inspect "$CTR" --format '{{range .Config.Env}}{{println .}}{{end}}' | sed -n 's/^WAZUH_AGENT_GROUP=//p')
  PASSWORD=$(podman secret inspect wazuh-enrol --showsecret --format '{{.SecretData}}')
  cp "$PINFILE" "$PINFILE.previous"; rm -f "$PINFILE"
  do_install
}

do_remove() {
  podman rm -f "$CTR" >/dev/null 2>&1 || true
  podman secret rm wazuh-enrol >/dev/null 2>&1 || true
  command -v wp-hardening.sh >/dev/null 2>&1 && wp-hardening.sh siem-deny >/dev/null 2>&1 || true
  rc-update del wazuh-agent default >/dev/null 2>&1 || true
  rm -f /etc/init.d/wazuh-agent; rm -rf "$CONFDIR"
  say "Volumes kept, so a re-install keeps this agent's identity."
  say "To discard it too:  podman volume rm wazuh-agent-etc wazuh-agent-queue"
  say "Then remove the record on the SIEM:  /var/ossec/bin/manage_agents"
  ok "agent removed from this tenant"
}

case "$CMD" in
  install) do_install ;;
  status)  do_status ;;
  logs)    do_logs ;;
  test)    do_test ;;
  upgrade) do_upgrade ;;
  remove)  do_remove ;;
  *) sed -n '4,11p' "$0"; exit 2 ;;
esac
