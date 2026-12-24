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
t 100204 "critical event"           "$(ev malware.finding critical)"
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
exit $bad
