#!/usr/bin/env bash
# Everything that can be checked without a Proxmox node or a built VM.
set -uo pipefail
cd "$(dirname "$0")/.."
fail=0

echo "── syntax ───────────────────────────────────────────────"
for f in install.sh lib/*.sh payload/install-siem.sh payload/stages/*.sh payload/bin/*.sh test/*.sh; do
  bash -n "$f" || { echo "  SYNTAX $f"; fail=1; }
done
# The agent script runs on Alpine, where /bin/sh is BusyBox ash, not bash.
# Checking it with bash would accept bashisms that fail on the host it is for.
sh -n agent/wasp/wasp-siem-agent.sh || { echo "  SYNTAX agent/wasp/wasp-siem-agent.sh"; fail=1; }
echo "  ok   $(ls install.sh lib/*.sh payload/install-siem.sh payload/stages/*.sh payload/bin/*.sh agent/wasp/*.sh | wc -l) scripts parse"

echo
echo "── xml ──────────────────────────────────────────────────"
python3 -I - <<'PY' || fail=1
import xml.etree.ElementTree as ET, sys
for f in ["payload/rules/wasp_decoders.xml", "payload/rules/wasp_rules.xml"]:
    try:
        ET.fromstring("<wrap>" + open(f).read() + "</wrap>")
        print(f"  ok   {f}")
    except Exception as e:
        print(f"  FAIL {f}: {e}"); sys.exit(1)
PY

echo
echo "── checks ───────────────────────────────────────────────"
for c in test/check-*.py; do python3 -I "$c" || fail=1; done

echo
[ "$fail" -eq 0 ] && echo "ALL CHECKS PASSED" || echo "CHECKS FAILED"
exit $fail
