#!/usr/bin/env python3
"""
check-rule-samples.py: the samples in siem-rules-test.sh fit the rules' patterns.

The real answer comes from the manager itself (siem-rules-test.sh, run at install
and at every update). This finds a wrong pattern before that, without Wazuh: each
sample must match its rule's own match, regex and program name, and no two rules
may have one number.
"""
import glob, os, re, sys
import xml.etree.ElementTree as ET
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
rules, bad = {}, []
for f in sorted(glob.glob(root + "/payload/rules/*_rules.xml")):
    for r in ET.fromstring("<w>" + open(f).read() + "</w>").iter("rule"):
        if r.get("id") in rules: bad.append(f"rule {r.get('id')} exists twice")
        rules[r.get("id")] = r
        for s in re.findall(r"\d+", r.findtext("if_sid", "") + " " + r.findtext("if_matched_sid", "")):
            if s.startswith("100") and s not in rules: bad.append(f"rule {r.get('id')} builds on {s}, which comes later or not at all")
n, tested, P = 0, set(), "Dec 25 02:38:01 pve1"
for line in open(root + "/payload/bin/siem-rules-test.sh"):
    m = re.match(r'^t (\d+)\s+"[^"]*"\s+"(\$P .*)"$', line.rstrip("\n"))
    t = re.match(r"^t (\d+)", line)
    if t: tested.add(t.group(1))
    if not m or m.group(1) not in rules: continue
    r, log = rules[m.group(1)], m.group(2).replace("$P", P); n += 1
    prog = re.match(r"\S+ \d+ \S+ \S+ ([\w-]+)\[\d+\]: (.*)", log)
    chain = [r] + [rules[s] for s in re.findall(r"\d+", r.findtext("if_sid", "")) if s in rules]
    for x in (r,):
        if x.find("regex") is not None and not re.search(x.findtext("regex"), prog.group(2)): bad.append(f"rule {m.group(1)}: regex does not match its sample")
        if x.find("match") is not None and x.findtext("match") not in prog.group(2): bad.append(f"rule {m.group(1)}: match is not in its sample")
        if x.find("program_name") is not None and not re.search(x.findtext("program_name"), prog.group(1)): bad.append(f"rule {m.group(1)}: program name does not match")
for i, r in rules.items():
    single = r.get("frequency") is None and r.get("level") != "0" and "syscheck" not in (r.findtext("group") or "")
    if single and i not in tested and i not in ("100205", "100215", "100315", "100111"): bad.append(f"rule {i} has no sample in siem-rules-test.sh")
if bad: print("\n".join("  FAIL " + b for b in bad)); sys.exit(1)
print(f"Rules: CLEAN, {len(rules)} rules, {n} log samples fit their patterns")
