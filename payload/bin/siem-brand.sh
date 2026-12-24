#!/usr/bin/env bash
# =============================================================================
# siem-brand.sh — apply, check or remove the dashboard branding
# =============================================================================
#   siem-brand.sh apply     install assets and set the config keys
#   siem-brand.sh status    report what is currently set, and whether it loads
#   siem-brand.sh revert    put Wazuh's own branding back
#
# WHY THIS IS A COMMAND AND NOT AN INSTALL STEP
#
# A Wazuh package upgrade replaces /etc/wazuh-dashboard/opensearch_dashboards.yml
# and the plugin's asset directory. Branding therefore survives exactly until
# the next upgrade, and the failure is quiet: the dashboard comes back with
# Wazuh's own logos and nothing says why. Run this after every upgrade.
# `status` is also what siem-validate.sh calls, so the check and the fix are
# the same code and cannot disagree.
# =============================================================================
set -euo pipefail

# shellcheck source=/dev/null
[ -r /etc/siem-install/vars.sh ] && . /etc/siem-install/vars.sh
# shellcheck source=/dev/null
[ -r /etc/siem-install/brand.env ] && . /etc/siem-install/brand.env

SRC=${SRC:-/opt/siem/branding}
OSD_YML=/etc/wazuh-dashboard/opensearch_dashboards.yml
ASSET_DIR=/usr/share/wazuh-dashboard/plugins/wazuh/public/assets/custom/images
WAZUH_YML=/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml
# The login page's background and button colour are files inside the dashboard.
CORE_DIR=/usr/share/wazuh-dashboard/src/core/server/core_app/assets
LOGIN_BG=${CORE_DIR}/wazuh_login_bg.svg

# Relative, not absolute. An absolute URL built from the FQDN breaks the moment
# someone reaches the dashboard by address instead of name, or before the DNS
# override exists — and "the logo is missing" is then blamed on the branding
# rather than on name resolution. A relative path is served by whatever host
# the browser already reached.
URL_BASE=${BRAND_URL_BASE:-/plugins/wazuh/assets/custom/images}

BRAND_TITLE=${BRAND_TITLE:-Security Monitoring}
BRAND_REPORT_HEADER=${BRAND_REPORT_HEADER:-}
BRAND_REPORT_FOOTER=${BRAND_REPORT_FOOTER:-}

say()  { printf '  %s\n' "$*"; }
ok()   { printf '  ok    %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*" >&2; }
warn() { printf '  WARN  %s\n' "$*"; }

need_root() { [ "$(id -u)" -eq 0 ] || { bad "run as root"; exit 1; }; }

# ── apply ────────────────────────────────────────────────────────────────────
do_apply() {
  need_root
  [ -d "$SRC" ] || { bad "no branding pack at ${SRC}"; exit 1; }
  [ -d "${ASSET_DIR%/custom/images}" ] || { bad "wazuh-dashboard is not installed"; exit 1; }

  install -d -m 0755 "$ASSET_DIR"
  local n=0
  for f in app-logo.png app-logo-dark.png healthcheck.png healthcheck-dark.png \
           loading.png loading-dark.png reports.png mark-square.png \
           mark-square-dark.png favicon-32.png favicon-64.png logo-full.png; do
    [ -f "${SRC}/${f}" ] || continue
    # Wazuh rejects an asset over 1 MB without saying so in the UI.
    if [ "$(stat -c %s "${SRC}/${f}")" -gt 1000000 ]; then
      warn "${f} is over Wazuh's 1 MB limit and was skipped"
      continue
    fi
    install -m 0644 "${SRC}/${f}" "${ASSET_DIR}/${f}"
    n=$((n+1))
  done
  chown -R wazuh-dashboard:wazuh-dashboard "$ASSET_DIR" 2>/dev/null || true
  ok "${n} asset(s) installed to ${ASSET_DIR}"

  # opensearch_dashboards.yml. The whole managed block is replaced between
  # markers rather than edited in place, so re-running is idempotent and an
  # upgrade that restores the stock file is simply re-marked.
  [ -f "${OSD_YML}.pre-brand" ] || cp -a "$OSD_YML" "${OSD_YML}.pre-brand"

  python3 - "$OSD_YML" "$URL_BASE" "$BRAND_TITLE" <<'PY'
import re, sys
path, base, title = sys.argv[1], sys.argv[2], sys.argv[3]
BEGIN, END = "# >>> siem-brand begin", "# <<< siem-brand end"
block = f"""{BEGIN}
# Managed by siem-brand.sh. Edits between these markers are replaced.
opensearchDashboards.branding:
  loadingLogo:
    defaultUrl: "{base}/loading.png"
    darkModeUrl: "{base}/loading-dark.png"
  mark:
    defaultUrl: "{base}/mark-square.png"
    darkModeUrl: "{base}/mark-square-dark.png"
  logo:
    defaultUrl: "{base}/app-logo.png"
    darkModeUrl: "{base}/app-logo-dark.png"
  # faviconUrl and applicationTitle are OpenSearch Dashboards settings that
  # Wazuh's branding page does not document. They work on 4.14; treat them as
  # the first thing to check if an upgrade changes the tab title back.
  faviconUrl: "{base}/favicon-32.png"
  applicationTitle: "{title}"
  useExpandedHeader: false
# The login box has a logo setting of its own.
opensearch_security.ui.basicauth.login.brandimage: "{base}/logo-full.png"
{END}
"""
s = open(path).read()
s = re.sub(r"\n*" + re.escape(BEGIN) + r".*?" + re.escape(END) + r"\n?", "\n", s, flags=re.S)
# A key given twice stops the dashboard from starting, so any other branding
# section goes first.
s = re.sub(r"^opensearch_security\.ui\.basicauth\.login\.brandimage:[^\n]*\n", "", s, flags=re.M)
s = re.sub(r"^opensearchDashboards\.branding[^\n]*\n(?:[ \t]+[^\n]*\n)*", "", s, flags=re.M)
s = s.rstrip("\n") + "\n\n" + block
open(path, "w").write(s)
PY
  ok "opensearch_dashboards.yml branding block written"

  # The login page. Before sign-in it shows none of the settings above.
  if [ -f "${SRC}/login-bg.svg" ] && [ -f "$LOGIN_BG" ]; then
    [ -f "${LOGIN_BG}.pre-brand" ] || cp -a "$LOGIN_BG" "${LOGIN_BG}.pre-brand"
    cat "${SRC}/login-bg.svg" > "$LOGIN_BG"
    for f in "$CORE_DIR"/*.css; do
      grep -q 'wz-login' "$f" || continue
      sed -i '/siem-brand begin/,/siem-brand end/d' "$f"
      printf '/* siem-brand begin */\n.wz-login{background-position:center!important}\n.wz-login .btn-login{background-color:%s!important;border-color:%s!important}\n/* siem-brand end */\n' \
        "${BRAND_BUTTON:-#303033}" "${BRAND_BUTTON:-#303033}" >> "$f"
    done
    ok "login page: background, logo and button"
  else
    warn "login page background not replaced (no login-bg.svg in the pack, or the dashboard moved its file)"
  fi

  # The Wazuh app's own logo settings. Wazuh flags these in-file settings for
  # deprecation and points at Dashboard management > App Settings instead, so
  # they are written on a best-effort basis and the UI remains the supported
  # path. Written anyway because a fresh VM should look right before anyone
  # logs in to click through a settings page.
  if [ -f "$WAZUH_YML" ]; then
    cp -a "$WAZUH_YML" "${WAZUH_YML}.pre-brand" 2>/dev/null || true
    sed -i -E '/^[# ]*customization\.(enabled|logo\.(app|sidebar|healthcheck|reports)|reports\.(header|footer))[: ]/d' "$WAZUH_YML"
    {
      echo "customization.enabled: true"
      echo "customization.logo.app: custom/images/app-logo.png"
      echo "customization.logo.sidebar: custom/images/mark-square.png"
      echo "customization.logo.healthcheck: custom/images/healthcheck.png"
      echo "customization.logo.reports: custom/images/reports.png"
      [ -n "$BRAND_REPORT_HEADER" ] && echo "customization.reports.header: \"${BRAND_REPORT_HEADER}\""
      [ -n "$BRAND_REPORT_FOOTER" ] && echo "customization.reports.footer: \"${BRAND_REPORT_FOOTER}\""
    } >> "$WAZUH_YML"
    chown wazuh-dashboard:wazuh-dashboard "$WAZUH_YML" 2>/dev/null || true
    ok "Wazuh app customization written (deprecated in-file form; the UI is authoritative)"
  else
    warn "wazuh.yml not found at ${WAZUH_YML} — set the app logos from the UI"
  fi

  systemctl restart wazuh-dashboard
  ok "wazuh-dashboard restarted"
  for _ in $(seq 1 60); do
    [ "$(curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1${URL_BASE}/app-logo.png")" = 200 ] && break
    sleep 5
  done
  do_status
}

# ── status ───────────────────────────────────────────────────────────────────
# Checks that the assets are actually SERVED, not just that the config mentions
# them. A path typo produces a config that looks correct and a header that is
# blank, and only a fetch can tell those apart.
do_status() {
  local rc=0
  if grep -q '>>> siem-brand begin' "$OSD_YML" 2>/dev/null; then
    ok "branding block present in opensearch_dashboards.yml"
  else
    bad "no branding block in opensearch_dashboards.yml"; rc=1
  fi

  local missing=0
  for f in loading.png loading-dark.png mark-square.png mark-square-dark.png \
           app-logo.png app-logo-dark.png reports.png favicon-32.png; do
    [ -f "${ASSET_DIR}/${f}" ] || { bad "asset missing on disk: ${f}"; missing=$((missing+1)); }
  done
  [ "$missing" -eq 0 ] && ok "all assets present in ${ASSET_DIR}"
  [ "$missing" -eq 0 ] || rc=1

  if systemctl is-active --quiet wazuh-dashboard; then
    if curl -sk https://127.0.0.1/ui/wazuh_login_bg.svg 2>/dev/null | cmp -s - "${SRC}/login-bg.svg" \
       && grep -q '^opensearch_security.ui.basicauth.login.brandimage' "$OSD_YML" \
       && [ "$(curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1${URL_BASE}/logo-full.png")" = 200 ]; then
      ok "the login page carries the brand"
    else
      bad "the login page still shows Wazuh's own background or logo"; rc=1
    fi
    local code
    code=$(curl -sk -o /dev/null -w '%{http_code}' \
            "https://127.0.0.1/plugins/wazuh/assets/custom/images/app-logo.png" 2>/dev/null || echo 000)
    if [ "$code" = "200" ]; then
      ok "assets are served (HTTP 200 for app-logo.png)"
    else
      bad "the dashboard does not serve app-logo.png (HTTP ${code}) — the config path is wrong"
      rc=1
    fi
  else
    warn "wazuh-dashboard is not running; cannot check that assets are served"
  fi
  return $rc
}

# ── revert ───────────────────────────────────────────────────────────────────
do_revert() {
  need_root
  [ -f "${OSD_YML}.pre-brand" ] && cp -a "${OSD_YML}.pre-brand" "$OSD_YML" && ok "opensearch_dashboards.yml restored"
  [ -f "${WAZUH_YML}.pre-brand" ] && cp -a "${WAZUH_YML}.pre-brand" "$WAZUH_YML" && ok "wazuh.yml restored"
  [ -f "${LOGIN_BG}.pre-brand" ] && cp -a "${LOGIN_BG}.pre-brand" "$LOGIN_BG" && ok "login page restored"
  sed -i '/siem-brand begin/,/siem-brand end/d' "$CORE_DIR"/*.css 2>/dev/null || true
  rm -rf "$ASSET_DIR" && ok "custom assets removed"
  systemctl restart wazuh-dashboard
  ok "wazuh-dashboard restarted with stock branding"
}

case "${1:-}" in
  apply)  do_apply ;;
  status) do_status ;;
  revert) do_revert ;;
  *) sed -n '3,8p' "$0"; exit 2 ;;
esac
