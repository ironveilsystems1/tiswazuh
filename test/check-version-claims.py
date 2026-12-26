#!/usr/bin/env python3
"""
check-version-claims.py — the docs agree with the shipped version.

A version that is wrong in one place is worse than no version at all: it is
the number that goes on the change ticket, and the one somebody reasons from
during an incident.
"""
import os, re, sys

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
inst = open(os.path.join(root, "install.sh")).read()

ver = re.search(r'^SIEM_VERSION="([^"]+)"', inst, re.M)
rel = re.search(r'^SIEM_RELEASE="([^"]+)"', inst, re.M)
stream = re.search(r'^WAZUH_STREAM="([^"]+)"', inst, re.M)
problems = []
if not (ver and rel and stream):
    sys.exit("install.sh does not define SIEM_VERSION, SIEM_RELEASE and WAZUH_STREAM")
if ver.group(1) != rel.group(1):
    problems.append(f"SIEM_VERSION={ver.group(1)} but SIEM_RELEASE={rel.group(1)}")

chg = open(os.path.join(root, "CHANGELOG.md")).read()
if f"## {ver.group(1)}" not in chg:
    problems.append(f"CHANGELOG.md has no '## {ver.group(1)}' section")

st = stream.group(1)
for doc in ("README.md", "CHANGELOG.md", "ARCHITECTURE.md"):
    txt = open(os.path.join(root, doc)).read()
    for m in re.finditer(r"Wazuh (\d+\.\d+)", txt):
        if m.group(1) != st and m.group(1) != "5.0":   # 5.0 is named as what this is not
            problems.append(f"{doc}: mentions Wazuh {m.group(1)}, install.sh pins {st}")

if problems:
    print(f"FOUND {len(problems)} version problem(s):")
    for p in sorted(set(problems)):
        print("  " + p)
    sys.exit(1)
print(f"Version claims: CLEAN — {ver.group(1)}, Wazuh stream {st}, docs agree")
