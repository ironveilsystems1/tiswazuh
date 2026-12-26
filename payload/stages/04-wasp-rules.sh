# shellcheck shell=bash
# The fleet: rules, decoders, and one shared agent config per kind of machine
# (wasp, npmplus, proxmox, opnsense). An agent is enrolled by name and group and
# then collects the right things; per-host edits would drift.
#
# siem-update.sh does the work, so a SIEM that already runs is updated by the
# very steps that built this one: checked before the restart, tested after it.
/usr/local/bin/siem-update.sh rules "${SIEM_DIR:-/opt/siem}" || die "the rules are not installed"
