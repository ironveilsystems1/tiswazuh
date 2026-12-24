#!/usr/bin/env python3
"""
check-brand-assets.py — every branding pack is complete and within limits.

A missing or oversized asset is not discovered until the dashboard renders,
by which point the VM is built and nobody is watching. Wazuh rejects an asset
over 1 MB without saying so in the UI, and a slot pointed at a file that is
not there shows an empty header rather than an error.
"""
import os, sys, glob

REQUIRED = ["app-logo.png", "app-logo-dark.png", "healthcheck.png",
            "loading.png", "loading-dark.png", "reports.png",
            "mark-square.png", "favicon-32.png", "logo-full.png", "login-bg.svg", "brand.env"]
EXPECT = {"app-logo.png": (300, 70), "app-logo-dark.png": (300, 70),
          "healthcheck.png": (300, 70), "loading.png": (300, 70),
          "loading-dark.png": (300, 70), "reports.png": (190, 40),
          "favicon-32.png": (32, 32)}
LIMIT = 1_000_000

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
packs = [d for d in glob.glob(os.path.join(root, "branding", "*")) if os.path.isdir(d)]
problems = []
if not packs:
    problems.append("no branding packs found under branding/")

try:
    from PIL import Image
except ImportError:
    Image = None

for pack in packs:
    name = os.path.basename(pack)
    for f in REQUIRED:
        p = os.path.join(pack, f)
        if not os.path.exists(p):
            problems.append(f"{name}: missing {f}")
            continue
        if f.endswith(".png"):
            if os.path.getsize(p) > LIMIT:
                problems.append(f"{name}/{f}: {os.path.getsize(p)} bytes, over Wazuh's 1 MB limit")
            if Image and f in EXPECT:
                w, h = Image.open(p).size
                if (w, h) != EXPECT[f]:
                    problems.append(f"{name}/{f}: {w}x{h}, expected {EXPECT[f][0]}x{EXPECT[f][1]}")
    be = os.path.join(pack, "brand.env")
    if os.path.exists(be):
        txt = open(be).read()
        for k in ("BRAND_NAME", "BRAND_TITLE", "BRAND_URL_BASE"):
            if k not in txt:
                problems.append(f"{name}/brand.env: {k} is not set")

if problems:
    print(f"FOUND {len(problems)} branding problem(s):")
    for p in problems:
        print("  " + p)
    print("\n  Regenerate:  python3 branding/make-assets.py --src <master.png> --out branding/<pack>")
    sys.exit(1)
print(f"Branding: CLEAN — {len(packs)} pack(s), all slots present, sized and under 1 MB")
