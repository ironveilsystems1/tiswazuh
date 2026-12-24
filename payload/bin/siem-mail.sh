#!/usr/bin/env bash
# =============================================================================
# siem-mail.sh: email alerts through a normal mail server
# =============================================================================
#   siem-mail.sh setup [min-level]   asks for the server, sign-in and recipient
#   siem-mail.sh test                sends one message
#   siem-mail.sh off                 stops the emails
#
# Wazuh cannot sign in to a mail server itself. A small local Postfix does that
# for it. It listens on this machine only.
# Level 12 and up is the default: malware found, wp-config.php changed, a
# must-use plugin changed outside an update.
# =============================================================================
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
CONF=/var/ossec/etc/ossec.conf
ok()  { printf '  ok    %s\n' "$*"; }
die() { printf '  FAIL  %s\n' "$*" >&2; exit 1; }
_set() { python3 - "$CONF" "$@" <<'PY'
import re, sys
p, on, to, frm, lvl = sys.argv[1:6]
s = open(p).read()
def tag(s, t, v):
    if re.search(rf"<{t}>.*?</{t}>", s): return re.sub(rf"<{t}>.*?</{t}>", lambda m: f"<{t}>{v}</{t}>", s, count=1)
    return s.replace("</global>", f"  <{t}>{v}</{t}>\n  </global>", 1)
s = tag(s, "email_notification", on)
if on == "yes":
    for t, v in (("smtp_server", "127.0.0.1"), ("email_from", frm), ("email_to", to), ("email_maxperhour", "20")): s = tag(s, t, v)
    s = re.sub(r"<email_alert_level>.*?</email_alert_level>", f"<email_alert_level>{lvl}</email_alert_level>", s)
open(p, "w").write(s)
PY
}
_test() {
  local to id=$RANDOM; to=$(sed -n 's/.*<email_to>\(.*\)<\/email_to>.*/\1/p' $CONF | head -1)
  local from; from=$(sed -n 's/.*<email_from>\(.*\)<\/email_from>.*/\1/p' $CONF | head -1)
  printf 'From: %s\nTo: %s\nSubject: SIEM test message %s\n\nEmail from the SIEM works.\n' "$from" "$to" "$id" | sendmail -f "$from" "$to"
  for _ in $(seq 1 20); do sleep 2; r=$(journalctl -t postfix/smtp --since -1min -o cat | grep "to=<$to>" | tail -1); [ -n "$r" ] && break; done
  case "${r:-}" in *status=sent*) ok "the mail server accepted test message ${id} for ${to}" ;;
    *) die "not sent: ${r:-no answer from the mail server}" ;; esac
}
case "${1:-}" in
  setup)
    LVL=${2:-12}; case "$LVL" in ''|*[!0-9]*) die "the level is a number, 1-15" ;; esac
    read -rp "  Mail server name        : " H; read -rp "  Port [587]              : " P; P=${P:-587}
    read -rp "  Sign-in name            : " U; read -rsp "  Password (not shown)    : " W; echo
    read -rp "  Send from [$U]: " F; F=${F:-$U}; read -rp "  Send alerts to          : " T
    [ -n "$H" ] && [ -n "$U" ] && [ -n "$W" ] && [ -n "$T" ] || die "server, sign-in, password and recipient are all needed"
    export DEBIAN_FRONTEND=noninteractive
    echo "postfix postfix/main_mailer_type select No configuration" | debconf-set-selections
    apt-get install -y -qq postfix libsasl2-modules >/dev/null
    umask 077; printf '[%s]:%s %s:%s\n' "$H" "$P" "$U" "$W" > /etc/postfix/sasl_passwd; umask 022
    cat > /etc/postfix/main.cf <<CF
compatibility_level = 3.6
inet_interfaces = loopback-only
mydestination =
myhostname = $(hostname -f 2>/dev/null || hostname)
relayhost = [$H]:$P
smtp_sasl_auth_enable = yes
smtp_sasl_password_maps = texthash:/etc/postfix/sasl_passwd
smtp_sasl_security_options = noanonymous
smtp_tls_security_level = secure
smtp_tls_CAfile = /etc/ssl/certs/ca-certificates.crt
$( [ "$P" = 465 ] && echo 'smtp_tls_wrappermode = yes' )
CF
    [ -f /etc/postfix/master.cf ] || cp /usr/share/postfix/master.cf.dist /etc/postfix/master.cf
    systemctl enable postfix >/dev/null 2>&1; systemctl restart postfix
    _set yes "$T" "$F" "$LVL"
    /var/ossec/bin/wazuh-analysisd -t >/dev/null 2>&1 || die "Wazuh does not accept the new configuration"
    systemctl restart wazuh-manager; ok "alerts of level ${LVL} and up go to ${T}"; _test ;;
  test) _test ;;
  off)  _set no x x x; systemctl restart wazuh-manager; ok "email alerts are off" ;;
  *) sed -n '5,7p' "$0"; exit 2 ;;
esac
