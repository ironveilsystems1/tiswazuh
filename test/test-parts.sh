#!/usr/bin/env bash
# test-parts.sh: the parts of the build that can be run without a node or a VM.
set -uo pipefail
cd "$(dirname "$0")/.."; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; bad=0
ok() { if [ "$1" = 1 ]; then echo "  ok   $2"; else echo "  FAIL $2 ${3:-}"; bad=1; fi; }

# A stage that fails half-way stops the install and is not marked done.
mkdir -p "$T/s" "$T/st"; printf 'ok one\nfalse\nok never\n' > "$T/s/00-a.sh"; echo 'ok two' > "$T/s/01-b.sh"
sed -n '/^for stage in/,/^done/p' payload/install-siem.sh > "$T/loop"
o=$(SIEM_DIR=$T STATE_DIR=$T/st LOG=x bash -c 'set -euo pipefail; hdr(){ :; }; ok(){ echo "$1"; }; export -f hdr ok; mkdir -p $SIEM_DIR/stages; cp $SIEM_DIR/s/* $SIEM_DIR/stages; . $SIEM_DIR/loop' 2>&1); rc=$?
ok "$([ $rc = 1 ] && ! grep -q never <<<"$o" && ! grep -q two <<<"$o" && [ ! -e "$T/st/.stage-00-a" ] && echo 1)" "a failed step stops the install" "$o"

# Agent networks: ranges, networks and addresses; a range of networks refused.
fn=$(sed -n '/^_is_ip()/,/-eq 4 \]; }/p' lib/01-interactive-setup.sh); lp=$(sed -n '/^WASP_NETS=\$(printf/,/^done/p' lib/01-interactive-setup.sh)
N() { WASP_NETS="$1" bash -c "msg_err() { echo ERR; exit 1; }; $fn
$lp
echo \$WASP_NETS"; }
ok "$([ "$(N '10.20.101.0-10.20.110.255, 10.9.0.0/16,10.1.1.1')" = '10.20.101.0-10.20.110.255,10.9.0.0/16,10.1.1.1' ] && [ "$(N 10.20.101.0/24-10.20.110.0/24)" = ERR ] && [ "$(N 10.20.300.0/24)" = ERR ] && [ "$(N 'x;rm')" = ERR ] && echo 1)" "agent networks are checked"

# The firewall file parses and covers a tenant in the middle of the range.
sed -n '/^table inet filter/,/^NFT/p' payload/stages/00-base.sh | sed '$d' > "$T/tpl"
( WASP_NETS=10.20.101.0-10.20.110.255 MGMT_CIDR=10.20.1.0/24 PROXY_IP=10.20.10.10; eval "cat <<E
$(cat "$T/tpl")
E" ) > "$T/nft"
if command -v nft >/dev/null 2>&1; then nft -c -f "$T/nft" 2>"$T/e"; r=$?; [ $r = 0 ] || grep -q 'Operation not permitted' "$T/e" && r=0; ok "$([ $r = 0 ] && echo 1)" "the VM's firewall parses" "$(head -3 "$T/e")"
else ok "$(grep -q '10.20.101.0-10.20.110.255' "$T/nft" && echo 1)" "the VM's firewall has the range"; fi

# The root filesystem is found among three ext4 look-alikes.
grep -q 'os-release' lib/04-payload-inject.sh; ok "$([ $? = 0 ] && echo 1)" "the root partition is recognised by what is on it"

# Every tool a stage calls is shipped.
m=""; for t in $(grep -rhoE 'siem-[a-z-]+\.sh' payload/stages | grep -v wasp-siem | sort -u); do [ -f "payload/bin/$t" ] || m="$m $t"; done; ok "$([ -z "$m" ] && echo 1)" "every tool the stages call exists" "$m"

# Branding: applied twice, one block, no second 'branding' key.
# The disk name keeps its colon (raid5-ssd:vm-105-disk-1).
_x=$(sed -n 's/^_disk=\$(\(.*\))$/\1/p' lib/05-vm-create-and-start.sh)
ok "$([ "$(VMID=1 bash -c "qm() { printf 'scsihw: x\nunused0: raid5-ssd:vm-1-disk-1\n'; }; $_x")" = raid5-ssd:vm-1-disk-1 ] && echo 1)" "the imported disk's name is read whole"
python3 - <<'PY' && ok 1 "branding config stays valid YAML with one branding key" || ok 0 "branding config"
import re,subprocess,sys,tempfile,os
s=open('payload/bin/siem-brand.sh').read(); code=re.search(r"<<'PY'\n(.*?)\nPY\n",s,re.S).group(1)
f=tempfile.mktemp(); open(f,'w').write("server.port: 443\nopensearchDashboards.branding:\n  useExpandedHeader: false\nuiSettings.overrides.defaultRoute: /app/wz-home\n")
for _ in 1,2: subprocess.run([sys.executable,'-c',code,f,'/x','T'],check=True)
t=open(f).read(); assert len(re.findall(r'^opensearchDashboards\.branding:',t,re.M))==1,t; assert 'defaultRoute' in t
PY

# The agent: every argument it is given, on BusyBox, with podman stood in.
mkdir -p "$T/b" "$T/wp/logs" "$T/wp/html" "$T/i"; : > "$T/wp/logs/wasp-events.log"
cat > "$T/b/podman" <<'P'
#!/bin/sh
echo "podman $*" >> "$L"
case "$*" in *RepoDigests*) echo docker.io/wazuh/wazuh-agent@sha256:abc ;; *agentd.state*) echo connected ;; "secret create"*) cat > "$L.pw" ;; esac
P
printf '#!/bin/sh\necho "$0 $*" >> "$L"\n' | tee "$T/b/wp-hardening.sh" "$T/b/wasp-event.sh" "$T/b/rc-update" > "$T/b/nc"; chmod +x "$T/b/"*
sed "s#/etc/init.d/#$T/i/#g; s#^PINFILE=.*#PINFILE=$T/pin#; s#^WP_ROOT=.*#WP_ROOT=$T/wp#; s#^CONFDIR=.*#CONFDIR=$T/conf#; s#sleep [35]#:#; s#\"\$(id -u)\" -eq 0#1 = 1#" agent/wasp/wasp-siem-agent.sh > "$T/a.sh"
SHX=sh; command -v busybox >/dev/null 2>&1 && SHX="busybox sh"
o=$(printf 'S3cret\n' | L=$T/log PATH="$T/b:$PATH" $SHX "$T/a.sh" install --manager 10.0.0.9 --name wp01 --version 4.14.12 2>&1); rc=$?
# The proxy's agent: password never on a command line, and gone once enrolled.
mkdir -p "$T/n/nginx/logs"; : > "$T/n/nginx/logs/access.log"; : > "$T/log.keep"; cp "$T/log" "$T/log.keep"
cat > "$T/b/docker" <<'P'
#!/bin/sh
echo "docker $*" >> "$L"
case "$*" in *RepoDigests*) echo wazuh/wazuh-agent@sha256:abc ;; *agentd.state*) echo connected ;; "run "*) cp "$C/etc/authd.pass" "$L.seen" ;; esac
P
chmod +x "$T/b/docker"
sed "s#CONFDIR=\"/etc/npmplus-siem-agent\"#CONFDIR=\"$T/nc\"#; s#sleep 5#:#; s#\"\$(id -u)\" -eq 0#1 = 1#" agent/npmplus/npmplus-siem-agent.sh > "$T/n.sh"
n=$(printf 'S3cret\n' | L=$T/nlog C=$T/nc PATH="$T/b:$PATH" $SHX "$T/n.sh" install --manager 10.0.0.9 --name proxy --version 4.14.12 --data "$T/n" 2>&1); nrc=$?
ok "$([ $nrc = 0 ] && [ "$(cat "$T/nlog.seen")" = S3cret ] && [ ! -e "$T/nc/etc/authd.pass" ] && ! grep -q S3cret "$T/nlog" && grep -q '@sha256:abc' "$T/nlog" && ! grep -qE '/tls|/npmplus/npmplus|--privileged' "$T/nlog" && echo 1)" "NPMplus's agent installs, its password removed afterwards, no keys mounted" "$n"
ok "$([ $rc = 0 ] && grep -q 'WAZUH_MANAGER_SERVER=10.0.0.9' "$T/log" && grep -q 'siem-allow 10.0.0.9' "$T/log" && ! grep -q S3cret "$T/log" && [ "$(cat "$T/log.pw")" = S3cret ] && grep -q '@sha256:abc' "$T/pin" && echo 1)" "the agent installs, pinned, with the password out of sight" "$o"
o=$(printf 'x\n' | L=$T/log2 PATH="$T/b:$PATH" $SHX "$T/a.sh" upgrade --version 4.14 2>&1); ok "$([ $? != 0 ] && echo 1)" "a partial version is refused"

# Updating a running SIEM: applied, and put back when the new rules are wrong.
U="$T/u"; mkdir -p "$U/o/etc/rules" "$U/o/etc/decoders" "$U/o/bin" "$U/bin" "$U/home" "$U/stub" "$U/repo"
cp -r install.sh payload "$U/repo/"; echo old > "$U/o/etc/rules/wasp_rules.xml"; echo old > "$U/o/etc/decoders/wasp_decoders.xml"; echo mine > "$U/o/etc/rules/local_rules.xml"
printf '#!/bin/sh\n[ ! -e "$U/badagent" ]\n' > "$U/o/bin/verify-agent-conf"; printf '#!/bin/sh\n[ ! -e "$U/badrules" ]\n' > "$U/o/bin/wazuh-analysisd"
printf '#!/bin/sh\necho "$*" >> "$U/ctl"\n' > "$U/stub/systemctl"
cat > "$U/stub/install" <<'P'
#!/bin/sh
# as install(1), without the account "wazuh"
n=""; while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) n="$n $1"; shift ;; esac; done; exec /usr/bin/install $n
P
chmod +x "$U/o/bin/"* "$U/stub/"*; echo 'SIEM_VERSION=1.4' > "$U/vars"
printf '#!/bin/sh\n[ ! -e "$U/badtest" ]\n' > "$U/repo/payload/bin/siem-rules-test.sh"
up() { U="$U" PATH="$U/stub:$PATH" SIEM_OSSEC="$U/o" SIEM_BIN="$U/bin" SIEM_HOME="$U/home" SIEM_VARS="$U/vars" SIEM_KEEP="$U/keep" bash payload/bin/siem-update.sh "$@" 2>&1; }
snap() { (cd "$U/o/etc" && find . -type f -exec md5sum {} + | sort -k2); }
if [ "$(id -u)" = 0 ]; then
b=$(snap); o=$(up check "$U/repo"); ok "$([ "$(snap)" = "$b" ] && grep -q 'change .*wasp_rules' <<<"$o" && grep -q 'new .*proxmox' <<<"$o" && echo 1)" "an update can be looked at first, changing nothing" "$o"
for k in badagent badrules badtest; do : > "$U/$k"; o=$(up apply "$U/repo"); r=$?; rm -f "$U/$k"
  ok "$([ $r != 0 ] && [ "$(snap)" = "$b" ] && [ -z "$(ls "$U/bin")" ] && grep -q 1.4 "$U/vars" && echo 1)" "an update that fails ($k) puts everything back" "$o"; sleep 1; done
o=$(up apply "$U/repo"); ok "$([ $? = 0 ] && cmp -s payload/rules/wasp_rules.xml "$U/o/etc/rules/wasp_rules.xml" && [ -s "$U/o/etc/shared/proxmox/agent.conf" ] && [ ! -e "$U/o/etc/decoders/wasp_decoders.xml" ] && [ "$(cat "$U/o/etc/rules/local_rules.xml")" = mine ] && grep -q "SIEM_VERSION=$(sed -n 's/^SIEM_VERSION="\(.*\)"/\1/p' install.sh)" "$U/vars" && [ -x "$U/bin/siem-update.sh" ] && echo 1)" "an update is applied, your own rules left alone" "$o"
o=$(up check "$U/repo"); ok "$(grep -q 'nothing to change' <<<"$o" && echo 1)" "a second look finds nothing to do" "$o"

# The Proxmox host's agent.
A="$T/pa"; mkdir -p "$A/b" "$A/o/etc" "$A/o/var/run"; echo "status='connected'" > "$A/o/var/run/wazuh-agentd.state"
for c in systemctl apt-mark chown; do printf '#!/bin/sh\necho "%s $*" >> "$A/log"\n' $c > "$A/b/$c"; done
printf '#!/bin/sh\necho "apt-get $*" >> "$A/log"; [ ! -e "$A/list" ] || cp "$A/list" "$A/list.seen"\n' > "$A/b/apt-get"
printf '#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && echo key > "$2"; shift; done\n' > "$A/b/curl"
printf '#!/bin/sh\ncase "$*" in *show-keys*) echo "fpr:::::::::${FPR:-0DCFCA5547B19D2A6099506096B3EE5F29111145}:" ;; *) cat ;; esac\n' > "$A/b/gpg"
printf '#!/bin/sh\nexit 0\n' > "$A/b/timeout"; chmod +x "$A/b/"*
sed 's#sleep 5#cp "$OSSEC/etc/authd.pass" "$A/pw" 2>/dev/null#' agent/proxmox/pve-siem-agent.sh > "$A/s.sh"
pa() { printf 'S3cret\n' | A="$A" PATH="$A/b:$PATH" PVE_SIEM_RING="$A/ring" PVE_SIEM_LIST="$A/list" PVE_SIEM_OSSEC="$A/o" sh "$A/s.sh" "$@" 2>&1; }
o=$(pa install --manager 10.0.0.9 --name pve1 --version 4.14.12); r=$?
ok "$([ $r = 0 ] && grep -q 'wazuh-agent=4.14.12-1' "$A/log" && grep -q 'apt-mark hold wazuh-agent' "$A/log" && [ ! -e "$A/list" ] && [ -s "$A/list.seen" ] && ! grep -q S3cret "$A/log" && [ ! -e "$A/o/etc/authd.pass" ] && grep -q '<groups>proxmox' "$A/o/etc/ossec.conf" && ! grep -q S3cret "$A/o/etc/ossec.conf" && echo 1)" "the Proxmox agent installs, held, with the repository and the password gone afterwards" "$o"
: > "$A/log"; o=$(FPR=BAD pa install --manager 10.0.0.9 --version 4.14.12); ok "$([ $? != 0 ] && ! grep -q 'apt-get install' "$A/log" && echo 1)" "a signing key that is not Wazuh's is refused" "$o"
fi
exit $bad
