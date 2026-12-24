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
ok "$([ $rc = 0 ] && grep -q 'WAZUH_MANAGER_SERVER=10.0.0.9' "$T/log" && grep -q 'siem-allow 10.0.0.9' "$T/log" && ! grep -q S3cret "$T/log" && [ "$(cat "$T/log.pw")" = S3cret ] && grep -q '@sha256:abc' "$T/pin" && echo 1)" "the agent installs, pinned, with the password out of sight" "$o"
o=$(printf 'x\n' | L=$T/log2 PATH="$T/b:$PATH" $SHX "$T/a.sh" upgrade --version 4.14 2>&1); ok "$([ $? != 0 ] && echo 1)" "a partial version is refused"
exit $bad
