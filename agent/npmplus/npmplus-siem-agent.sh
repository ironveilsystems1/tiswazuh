#!/bin/sh
# =============================================================================
# npmplus-siem-agent.sh — run the Wazuh agent beside NPMplus (Docker)
# =============================================================================
#   npmplus-siem-agent.sh install --manager IP --version V [--name NAME]
#                                 [--data /opt/npmplus]   asks for the password
#   npmplus-siem-agent.sh status | logs | remove
#
# Run on the machine NPMplus runs on. The agent is a container of its own:
# NPMplus and CrowdSec are not restarted or changed.
#
# It is given the proxy's logs, its host files and its CrowdSec settings, read
# only. Not the certificates' keys, and not NPMplus's database.
# =============================================================================
set -eu
IMAGE_REPO="docker.io/wazuh/wazuh-agent"; CTR="wazuh-agent"; CONFDIR="/etc/npmplus-siem-agent"
ok()  { printf '  ok    %s\n' "$*"; }
die() { printf '  FAIL  %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run as root"
command -v docker >/dev/null 2>&1 || die "docker is not installed here"

MANAGER=""; NAME="$(hostname)"; TAG=""; DATA="/opt/npmplus"; PASSWORD=""
CMD="${1:-}"; [ $# -gt 0 ] && shift
while [ $# -gt 0 ]; do
  case "$1" in
    --manager) MANAGER="${2:-}"; shift 2 ;;
    --name)    NAME="${2:-}"; shift 2 ;;
    --version) TAG="${2:-}"; shift 2 ;;
    --data)    DATA="${2:-}"; shift 2 ;;
    *) die "unknown option: $1" ;;
  esac
done
_state()   { docker exec "$CTR" sed -n "s/^status='\(.*\)'/\1/p" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null; }
_reading() { docker exec "$CTR" grep -q "Analyzing file: '/host/npmplus/nginx/logs/access.log'" /var/ossec/logs/ossec.log 2>/dev/null; }

do_install() {
  [ -n "$MANAGER" ] || die "--manager is required"
  case "$NAME" in ''|*[!A-Za-z0-9._-]*) die "a name may hold only letters, digits, dot, underscore and hyphen" ;; esac
  case "$TAG" in [0-9]*.[0-9]*.[0-9]*) : ;; *) die "--version is required, e.g. 4.14.12: never newer than the manager" ;; esac
  [ -f "$DATA/nginx/logs/access.log" ] || die "no $DATA/nginx/logs/access.log: is NPMplus's data somewhere else? (--data)"
  if [ -t 0 ]; then printf '  Enrolment password (not shown): '; stty -echo; IFS= read -r PASSWORD || true; stty echo; echo
  else IFS= read -r PASSWORD || true; fi
  [ -n "$PASSWORD" ] || die "no enrolment password (it is on the SIEM: /root/siem-credentials.txt)"
  for p in 1515 1514; do
    nc -z -w 5 "$MANAGER" "$p" 2>/dev/null || die "cannot reach ${MANAGER}:${p}. It needs a firewall rule from here to
        ${MANAGER} on 1514-1515/tcp (opnsense/FIREWALL.md) and this address in the SIEM's agent networks."
  done
  ok "manager reachable on 1514 and 1515"

  docker pull -q "${IMAGE_REPO}:${TAG}" >/dev/null || die "could not pull ${IMAGE_REPO}:${TAG}"
  IMAGE=$(docker image inspect "${IMAGE_REPO}:${TAG}" --format '{{index .RepoDigests 0}}')
  ok "image ${IMAGE}"

  # The password is in this folder only until the agent has enrolled.
  install -d -m 0700 "$CONFDIR" "$CONFDIR/etc"
  printf '%s\n' "$PASSWORD" > "$CONFDIR/etc/authd.pass"; chmod 0644 "$CONFDIR/etc/authd.pass"
  cat > "$CONFDIR/etc/ossec.conf" <<CONF
<ossec_config>
  <client>
    <server><address>${MANAGER}</address><port>1514</port><protocol>tcp</protocol></server>
    <notify_time>20</notify_time>
    <time-reconnect>60</time-reconnect>
    <auto_restart>yes</auto_restart>
    <enrollment>
      <enabled>yes</enabled>
      <manager_address>${MANAGER}</manager_address>
      <port>1515</port>
      <agent_name>${NAME}</agent_name>
      <groups>npmplus</groups>
      <authorization_pass_path>etc/authd.pass</authorization_pass_path>
    </enrollment>
  </client>
  <rootcheck><disabled>yes</disabled></rootcheck>
  <sca><enabled>no</enabled></sca>
  <wodle name="syscollector"><disabled>yes</disabled></wodle>
  <active-response><disabled>yes</disabled></active-response>
</ossec_config>
CONF
  docker rm -f "$CTR" >/dev/null 2>&1 || true
  docker run -d --name "$CTR" --network host --restart always \
    --cap-drop ALL --cap-add DAC_READ_SEARCH --cap-add CHOWN --cap-add FOWNER --cap-add DAC_OVERRIDE \
    --cap-add SETUID --cap-add SETGID --cap-add KILL \
    --memory 256m --pids-limit 200 --security-opt no-new-privileges \
    -e WAZUH_MANAGER_SERVER="$MANAGER" -e WAZUH_REGISTRATION_SERVER="$MANAGER" \
    -e WAZUH_AGENT_NAME="$NAME" -e WAZUH_AGENT_GROUP=npmplus \
    -v "$CONFDIR:/wazuh-config-mount:ro" \
    -v wazuh-agent-etc:/var/ossec/etc -v wazuh-agent-queue:/var/ossec/queue \
    -v "$DATA/nginx:/host/npmplus/nginx:ro" -v "$DATA/custom_nginx:/host/npmplus/custom_nginx:ro" \
    -v "$DATA/crowdsec:/host/npmplus/crowdsec:ro" \
    "$IMAGE" >/dev/null || die "docker run failed"
  ok "container ${CTR} started as ${NAME} in group npmplus"
  i=0
  while [ $i -lt 24 ]; do
    if [ "$(_state)" = connected ] && _reading; then
      rm -f "$CONFDIR/etc/authd.pass"; docker exec "$CTR" rm -f /var/ossec/etc/authd.pass
      ok "connected to ${MANAGER} as ${NAME}, and reading the proxy's logs"; return 0
    fi
    i=$((i+1)); sleep 5
  done
  rm -f "$CONFDIR/etc/authd.pass"
  docker logs --tail 15 "$CTR" 2>&1 | sed 's/^/    /'
  die "state '$(_state)' after two minutes. If it says connected, the SIEM needs version 1.5 (group npmplus)."
}
do_remove() {
  docker rm -f "$CTR" >/dev/null 2>&1 || true; rm -rf "$CONFDIR"
  ok "agent removed. Its identity is kept: docker volume rm wazuh-agent-etc wazuh-agent-queue"
}
case "$CMD" in
  install) do_install ;;
  status)  docker ps -a --filter "name=${CTR}" --format '{{.Names}} {{.Status}}'; [ "$(_state)" = connected ] && ok connected || die "state: $(_state)" ;;
  logs)    docker logs --tail 80 "$CTR" ;;
  remove)  do_remove ;;
  *) sed -n '5,8p' "$0"; exit 2 ;;
esac
