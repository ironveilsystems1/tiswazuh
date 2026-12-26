#!/usr/bin/env bash
# siem-rules-test.sh: send one sample of each WASP line through the running
# manager and check which rule answers. Nothing is stored.
set -uo pipefail
bad=0
for _ in $(seq 1 30); do [ -S /var/ossec/queue/sockets/logtest ] && break; sleep 2; done
t() {  # expected rule, name, line
  local got
  got=$(printf '%s\n' "$3" | timeout 30 /var/ossec/bin/wazuh-logtest 2>&1 | sed -n "s/^[[:space:]]*id: '\([0-9]*\)'.*/\1/p" | tail -1)
  if [ "$got" = "$1" ]; then printf '  ok    %s (rule %s)\n' "$2" "$1"
  else printf '  FAIL  %s: rule %s expected, %s answered\n' "$2" "$1" "${got:-none}"; bad=1; fi
}
ev() { printf '{"timestamp":"2026-12-24T09:14:03Z","srcip":"203.0.113.9","wasp":{"v":1,"type":"%s","severity":"%s","msg":"sample","host":"wp01","site":"shop.example","source":"test","release":"10.63"%s}}' "$1" "$2" "${3:-}"; }
t 100201 "routine event"            "$(ev malware.scan info)"
t 100202 "medium event"             "$(ev wp.admin_login medium)"
t 100203 "high event"               "$(ev backup.local high)"
t 100204 "critical event"           "$(ev vuln.finding critical)"
t 100212 "malware on a site"        "$(ev malware.finding critical ',"file":"/x.php"')"
t 100214 "a backup was restored"    "$(ev selftest.result info ',"passed":"9","failed":"0"')"
t 100203 "a backup did not restore" "$(ev selftest.result high ',"passed":"8","failed":"1"')"
t 100205 "copy of an emailed alert" "$(ev alert critical)"
t 100210 "sign-in lockout"          "$(ev login.lockout high ',"user":"admin"')"
t 100230 "update started"           "$(ev update info ',"phase":"start","component":"plugin"')"
t 100299 "test event"               "$(ev siem.test info ',"test_id":"abc"')"
A='203.0.113.9 - - [24/Dec/2026:09:14:03 +0000]'
t 100112 "wp-admin page opened"     "$A \"GET /wp-admin/plugins.php HTTP/1.1\" 200 5120 \"-\" \"Mozilla/5.0\""
t 31108  "admin-ajax stays quiet"   "$A \"GET /wp-admin/admin-ajax.php HTTP/1.1\" 200 512 \"-\" \"Mozilla/5.0\""
t 100110 "admin path denied"        '[Thu Dec 24 09:14:03.123456 2026] [authz_core:error] [pid 42] [client 203.0.113.9:55000] AH01630: client denied by server configuration: /var/www/html/wp-admin/index.php'
t 100170 "outbound drop"            'Dec 24 09:14:03 wp01 kern.warn kernel: [ 100.1] nft-egress-drop IN= OUT=eth0 SRC=10.20.110.12 DST=198.51.100.7 LEN=60 PROTO=TCP SPT=40000 DPT=6667'
t 100172 "IPv6 housekeeping is quiet" 'Dec 24 09:14:03 wp01 kern.warn kernel: [ 100.1] nft-egress-drop IN= OUT=eth0 SRC=fe80::1 DST=ff02:0000:0000:0000:0000:0000:0000:0002 LEN=56 PROTO=ICMPv6 TYPE=133 CODE=0'
N='npmplus-access [24/Dec/2026:04:01:35 -0600] shop.example 203.0.113.9 0.154'
E='2026/12/24 04:01:36 [alert] 46#46: *15 [lua] crowdsec.lua:920: Allow(): [Crowdsec] denied'
t 100300 "proxy: a 404 stays quiet"  "$N \"GET /x HTTP/1.1\" 404 138 146 - Mozilla/5.0"
t 31108  "proxy: a page stays quiet" "$N \"GET / HTTP/2.0\" 200 138 146 - Mozilla/5.0"
t 100305 "proxy: no answer behind it" "$N \"GET / HTTP/2.0\" 502 138 146 - Mozilla/5.0"
t 100314 "proxy: a reload stays quiet" "2026/12/24 04:16:07 [error] 900#900: [lua] crowdsec.lua:248: init(): APPSEC is enabled on '127.0.0.1:7422'"
t 100310 "proxy: a ban stays quiet"  "$E '203.0.113.9' with 'ban' (by bouncer), client: 203.0.113.9, server: shop.example, request: \"GET /a HTTP/1.1\", host: \"shop.example\""
t 100311 "proxy: request filter"     "$E '203.0.113.9' with 'ban' (by appsec), client: 203.0.113.9, server: shop.example, request: \"GET /.env HTTP/1.1\", host: \"shop.example\""
P='Dec 25 02:38:01 pve1'
t 100353 "Proxmox: backups finished"   "$P pvescheduler[450408]: INFO: Backup job finished successfully"
t 100351 "Proxmox: a backup failed"    "$P pvescheduler[450408]: ERROR: Backup of VM 510 failed - job failed with err -5 - Input/output error"
t 100351 "Proxmox: ...one started by hand" "$P pvedaemon[2443]: ERROR: Backup of VM 510 failed - no space left"
t 100352 "Proxmox: the job had errors" "$P pvescheduler[450408]: INFO: Backup job finished with errors"
t 100355 "Proxmox: shell on the host"  "$P pvedaemon[2443]: <root@pam> starting task UPID:pve1:00015FD5:0016B1C2:6B2EFA56:vncshell::root@pam:"
t 100356 "Proxmox: a guest is deleted" "$P pvedaemon[2443]: <root@pam> starting task UPID:pve1:00015FD5:0016B1C2:6B2EFA56:qmdestroy:953:root@pam:"
t 87201  "Proxmox: failed sign-in"     "$P pvedaemon[2443]: authentication failure; rhost=203.0.113.9 user=root@pam msg=Authentication failure"
t 100360 "Proxmox: failing disk"       "$P smartd[900]: Device: /dev/sda [SAT], 8 Currently unreadable (pending) sectors"
t 100361 "Proxmox: array lost a disk"  "$P mdadm[901]: Fail event detected on md device /dev/md0, component device /dev/sdb1"
t 100401 "OPNsense: sign-in"           "$P audit[1200]: /index.php: Successful login for user 'root' from: 10.20.1.5"
t 100402 "OPNsense: failed sign-in"    "$P audit[1200]: /index.php: Web GUI authentication error for 'admin' from 203.0.113.9"
exit $bad
