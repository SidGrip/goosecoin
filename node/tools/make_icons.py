"""Makes the wallet's icon files from the one master drawing, crates/goose-wallet-app/icons/goosecoin-wallet.svg.

    python3 tools/make_icons.py            writes the files next to the drawing
    python3 tools/make_icons.py --check    writes nothing; exit 1 if a file there is not what this would write

It writes, into crates/goose-wallet-app/icons/:
    icon-<size>.png        16, 24, 32, 48, 64, 128, 256 and 512 px, 8-bit RGBA
    goosecoin-wallet.ico   the Windows icon: the 16 to 256 px pictures, each stored as PNG data
    icon-64.rgba           raw RGBA8 pixels (not premultiplied), row by row from the top, no header:
    icon-32.rgba           the window icon is read from these at run time, so the wallet needs no image library

Chromium draws the SVG at each size (straight from the shapes, never by shrinking a bigger picture) and hands
back the raw pixels; everything after that is this file: the PNG writer (zlib, no metadata chunks, no times)
and the ICO headers. Running it twice gives the same bytes. The bytes depend on the Chromium build (the
pixels) and on zlib (the PNG compression), so --check is meant for the machine that made the files.

Needs: Python 3 (standard library only), and node with Playwright's Chromium (node -e "require('playwright')").
"""
import os
import struct
import subprocess
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ICONS = os.path.normpath(os.path.join(HERE, "..", "crates", "goose-wallet-app", "icons"))
SVG = os.path.join(ICONS, "goosecoin-wallet.svg")

PNG_SIZES = (16, 24, 32, 48, 64, 128, 256, 512)
ICO_SIZES = (16, 24, 32, 48, 64, 128, 256)
RGBA_SIZES = (64, 32)

# Runs in node. For each size: the SVG, told to be that many pixels wide and high, is drawn 1:1 on a canvas
# and the canvas pixels (RGBA, not premultiplied) go to stdout, one size after the other.
RENDER_JS = r"""
const { chromium } = require('playwright');
const fs = require('fs');
(async () => {
  const [svgPath, ...sizes] = process.argv.slice(2);
  const svg = fs.readFileSync(svgPath, 'utf8');
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ viewport: { width: 600, height: 600 }, deviceScaleFactor: 1 });
    await page.setContent('<!doctype html><meta charset="utf-8"><title>icons</title>');
    for (const size of sizes.map(Number)) {
      const b64 = await page.evaluate(async ([svg, size]) => {
        const doc = new DOMParser().parseFromString(svg, 'image/svg+xml');
        doc.documentElement.setAttribute('width', size);
        doc.documentElement.setAttribute('height', size);
        const img = new Image();
        img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(new XMLSerializer().serializeToString(doc));
        await img.decode();
        if (img.naturalWidth !== size || img.naturalHeight !== size) throw new Error('the SVG did not take the size ' + size);
        const canvas = document.createElement('canvas');
        canvas.width = canvas.height = size;
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        ctx.drawImage(img, 0, 0);
        const px = ctx.getImageData(0, 0, size, size).data;
        let s = '';
        for (let i = 0; i < px.length; i += 0x8000) s += String.fromCharCode.apply(null, px.subarray(i, i + 0x8000));
        return btoa(s);
      }, [svg, size]);
      process.stdout.write(Buffer.from(b64, 'base64'));
    }
  } finally {
    await browser.close();
  }
})().catch(e => { console.error(e); process.exitCode = 1; });
"""


def render(sizes):
    """{size: RGBA bytes}, drawn by Chromium."""
    try:
        r = subprocess.run(["node", "-", SVG] + [str(s) for s in sizes], input=RENDER_JS.encode(),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
    except FileNotFoundError:
        sys.exit("make_icons: node is not installed (it runs Playwright's Chromium, which draws the SVG)")
    if r.returncode != 0:
        sys.exit("make_icons: Chromium could not draw the SVG:\n" + r.stderr.decode(errors="replace"))
    want = sum(4 * s * s for s in sizes)
    if len(r.stdout) != want:
        sys.exit(f"make_icons: got {len(r.stdout)} bytes of pixels, expected {want}")
    out, at = {}, 0
    for s in sizes:
        out[s] = r.stdout[at:at + 4 * s * s]
        at += 4 * s * s
    return out


# ---- PNG: 8-bit RGBA, three chunks (IHDR, IDAT, IEND), nothing that changes from run to run ----

def _chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def png(rgba, w, h):
    assert len(rgba) == 4 * w * h
    # every row starts with its filter byte; 0 = the row as it is (flat art packs best that way)
    rows = b"".join(b"\x00" + rgba[y * 4 * w:(y + 1) * 4 * w] for y in range(h))
    return (b"\x89PNG\r\n\x1a\n"
            + _chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))   # 8 bits, colour type 6 = RGBA
            + _chunk(b"IDAT", zlib.compress(rows, 9))
            + _chunk(b"IEND", b""))


# ---- ICO: ICONDIR, one ICONDIRENTRY per picture, then the pictures (each a whole PNG file) ----

def ico(pngs):
    """pngs: [(size, png bytes)]. A width or height of 256 is written as 0."""
    out = struct.pack("<HHH", 0, 1, len(pngs))                # reserved, type 1 = icon, count
    at = 6 + 16 * len(pngs)
    for size, data in pngs:
        assert 0 < size <= 256
        out += struct.pack("<BBBBHHII", size & 255, size & 255, 0, 0, 1, 32, len(data), at)
        at += len(data)                                       # ^ no palette, reserved, 1 plane, 32 bits
    return out + b"".join(data for _, data in pngs)


def build():
    """{file name: bytes} for everything this tool makes."""
    px = render(PNG_SIZES)
    big = px[512]
    # a blank or broken drawing must not become the icon: the corner is clear, the middle is solid
    if big[3] != 0 or big[4 * (256 * 512 + 256) + 3] != 255:
        sys.exit("make_icons: the drawing came out wrong (corner not clear or middle not solid)")
    files = {f"icon-{s}.png": png(px[s], s, s) for s in PNG_SIZES}
    files["goosecoin-wallet.ico"] = ico([(s, files[f"icon-{s}.png"]) for s in ICO_SIZES])
    for s in RGBA_SIZES:
        files[f"icon-{s}.rgba"] = px[s]
    return files


def main():
    check = "--check" in sys.argv[1:]
    files = build()
    stale = []
    for name, data in files.items():
        path = os.path.join(ICONS, name)
        if check:
            try:
                same = open(path, "rb").read() == data
            except FileNotFoundError:
                same = False
            if not same:
                stale.append(name)
        else:
            with open(path, "wb") as f:
                f.write(data)
        print(f"{name}: {len(data):,} bytes" + ("  DIFFERS" if name in stale else ""))
    if stale:
        print("not what make_icons.py writes: " + ", ".join(stale))
        sys.exit(1)


if __name__ == "__main__":
    main()
