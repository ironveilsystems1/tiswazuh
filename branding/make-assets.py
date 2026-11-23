#!/usr/bin/env python3
"""
make-assets.py — derive every Wazuh dashboard branding asset from one master logo.

WHY THIS EXISTS

Wazuh's branding slots want specific, awkward aspect ratios: 300x70 for the app
and health-check logos, 190x40 for the PDF report logo, and a roughly square
mark for the header. A brand's master artwork is almost never any of those.
Hand-cropping produces assets that drift apart over time and that nobody can
regenerate when the brand changes, so this does it from one file, repeatably.

It also builds the dark-mode variants, which matter more than they sound:
Wazuh's dashboard has a dark theme, and a logo whose text is near-black
disappears entirely against it. The failure is silent -- the image loads, the
slot is "configured", and the header simply looks empty.

WHAT IT PRODUCES

    logo-full.png        the master, trimmed to content
    mark.png             wordmark + device, tagline removed
    mark-square.png      256x256, for the header 'mark' slot and the favicon
    app-logo.png         300x70   customization.logo.app
    app-logo-dark.png    300x70
    healthcheck.png      300x70   customization.logo.healthcheck
    healthcheck-dark.png 300x70
    loading.png          300x70   opensearchDashboards.branding.loadingLogo
    loading-dark.png     300x70
    reports.png          190x40   customization.logo.reports
    favicon-32.png       32x32
    favicon-64.png       64x64
    favicon.ico          16/32/48/64

HOW THE SPLIT IS FOUND

The tagline is separated from the device by scanning the alpha channel for rows
that are empty on the LEFT side of the image only. A full-width scan does not
work when a device element (here, a globe) hangs lower than the wordmark and
overlaps the tagline's vertical range -- there is no fully empty row to find.
`--split` overrides it when the heuristic guesses wrong on a different brand.

DARK MODE

Greyscale pixels are remapped; coloured ones are left alone, so a brand colour
survives untouched. Dark greys go to near-white and light greys are dimmed,
which keeps a two-tone device readable instead of flattening it to one colour.
A straight luminance inversion was tried first and was wrong: it turned the
light-grey half of the device dark, so it vanished against the dark theme --
the same failure being fixed, moved to the other half of the artwork.

USAGE

    python3 make-assets.py --src tis/src/logo-master.png --out tis/
    python3 make-assets.py --src other/src/logo.png --out other/ --split 240
"""

import argparse
import os
import sys

try:
    from PIL import Image
except ImportError:
    sys.exit("Pillow is required:  pip install --break-system-packages Pillow")

# Slot sizes, from Wazuh's custom-branding documentation. Keep these here and
# not scattered through the stage scripts: when Wazuh changes a recommended
# size, this is the one place that needs editing.
SLOTS = {
    "app-logo": (300, 70),
    "healthcheck": (300, 70),
    "loading": (300, 70),
    "reports": (190, 40),
}

# Anything less saturated than this counts as grey and is remapped for dark
# mode. Brand colours sit well above it; "black" text and grey devices well
# below. 40/255 leaves room for artwork that is not perfectly neutral.
GREY_SATURATION = 40


def trim(img):
    """Crop to the alpha bounding box."""
    box = img.split()[-1].getbbox()
    return img.crop(box) if box else img


def find_split(img, left_fraction=0.73):
    """
    Return the y below which the tagline lives, or None.

    Scans only the left portion so a device hanging lower on the right does not
    bridge the gap the scan is looking for. Returns the start of the widest
    empty run in the lower half of the image.
    """
    w, h = img.size
    alpha = img.split()[-1].load()
    limit = int(w * left_fraction)
    runs, start = [], None
    for y in range(h):
        empty = not any(alpha[x, y] > 16 for x in range(limit))
        if empty and start is None:
            start = y
        elif not empty and start is not None:
            runs.append((start, y - 1))
            start = None
    if start is not None:
        runs.append((start, h - 1))

    # Only gaps that begin past the midpoint can be the tagline separator; a gap
    # near the top is just the margin above the artwork.
    candidates = [r for r in runs if r[0] > h * 0.45 and r[1] < h * 0.95]
    if not candidates:
        return None
    widest = max(candidates, key=lambda r: r[1] - r[0])
    return widest[0]


def to_dark(img):
    """Remap greyscale pixels for a dark background; leave colour alone."""
    img = img.convert("RGBA")
    px = img.load()
    w, h = img.size
    for y in range(h):
        for x in range(w):
            r, g, b, a = px[x, y]
            if a == 0:
                continue
            hi, lo = max(r, g, b), min(r, g, b)
            if hi - lo > GREY_SATURATION:
                continue                      # a brand colour — keep it
            lum = (r + g + b) // 3
            v = 245 if lum < 128 else 200     # dark ink -> near-white
            px[x, y] = (v, v, v, a)           # light grey -> dimmed, still visible
    return img


def fit(img, size, pad_ratio=0.04):
    """Scale to fit inside `size` with a small margin, centred, transparent."""
    tw, th = size
    inner = (max(1, int(tw * (1 - pad_ratio * 2))), max(1, int(th * (1 - pad_ratio * 2))))
    work = img.copy()
    work.thumbnail(inner, Image.LANCZOS)
    canvas = Image.new("RGBA", size, (0, 0, 0, 0))
    canvas.paste(work, ((tw - work.width) // 2, (th - work.height) // 2), work)
    return canvas


def square(img, size=256):
    """Centre the artwork on a transparent square."""
    work = img.copy()
    work.thumbnail((size, size), Image.LANCZOS)
    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    canvas.paste(work, ((size - work.width) // 2, (size - work.height) // 2), work)
    return canvas


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True, help="master logo (PNG with alpha)")
    ap.add_argument("--out", required=True, help="output directory")
    ap.add_argument("--split", type=int, default=None,
                    help="y below which the tagline sits; auto-detected if omitted")
    ap.add_argument("--device-x", type=float, default=None,
                    help="fraction of width where the square device starts, "
                         "e.g. 0.73; defaults to using the whole mark")
    args = ap.parse_args()

    src = Image.open(args.src).convert("RGBA")
    full = trim(src)
    out = args.out
    os.makedirs(out, exist_ok=True)

    split = args.split if args.split is not None else find_split(full)
    if split is None:
        print("  no tagline gap found — using the whole logo as the mark")
        mark = full
    else:
        mark = trim(full.crop((0, 0, full.width, split)))
        print(f"  tagline split at y={split}: mark is {mark.width}x{mark.height}")

    if args.device_x is not None:
        dev = trim(mark.crop((int(mark.width * args.device_x), 0, mark.width, mark.height)))
    else:
        dev = mark

    mark_dark = to_dark(mark)

    written = []

    def save(img, name):
        p = os.path.join(out, name)
        img.save(p)
        written.append((name, f"{img.width}x{img.height}"))

    save(full, "logo-full.png")
    save(mark, "mark.png")
    save(square(dev), "mark-square.png")
    save(square(to_dark(dev)), "mark-square-dark.png")

    for name, size in SLOTS.items():
        save(fit(mark, size), f"{name}.png")
        if name != "reports":          # PDF reports are always on white
            save(fit(mark_dark, size), f"{name}-dark.png")

    ico_src = square(dev, 256)
    save(ico_src.resize((64, 64), Image.LANCZOS), "favicon-64.png")
    save(ico_src.resize((32, 32), Image.LANCZOS), "favicon-32.png")
    ico_src.save(os.path.join(out, "favicon.ico"),
                 sizes=[(16, 16), (32, 32), (48, 48), (64, 64)])
    written.append(("favicon.ico", "16/32/48/64"))

    width = max(len(n) for n, _ in written)
    for name, dims in written:
        size = os.path.getsize(os.path.join(out, name))
        flag = "  OVER 1MB LIMIT" if size > 1_000_000 else ""
        print(f"  {name:<{width}}  {dims:>11}  {size // 1024:>4} KB{flag}")


if __name__ == "__main__":
    main()
