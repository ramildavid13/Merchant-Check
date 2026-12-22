"""Draws merchant_check.ico: white M + blue C on a dark tile. Every size is drawn on its own with all straight
edges on whole pixels, so Windows never has to stretch one and the taskbar icon stays sharp at any scaling.
Usage: python qa/make_icon.py   (needs Pillow; only for changing the logo, the app itself does not need it)"""
import io
import struct
import sys
from pathlib import Path

from PIL import Image, ImageDraw

SIZES = (16, 20, 24, 28, 30, 32, 36, 40, 42, 48, 56, 60, 64, 72, 80, 96, 128, 256)
TILE, WHITE, BLUE = (20, 26, 35), (255, 255, 255), (69, 137, 255)
K = 16                                          # supersampling; box filter keeps whole-pixel edges exact


def layout(s):
    """Whole-pixel geometry: stroke, x of M, width of M, x of C, width of C, top, height."""
    w = max(2, round(s * 0.094))
    m = max(1, round(s * (0.07 if s <= 24 else 0.105)))
    gap = max(1, round(s * 0.055))
    inner = s - 2 * m - gap
    mw = round(inner * 0.54)
    if (mw - w) % 2 and s <= 48:                # the point of the M sits in the middle of whole pixels
        mw += 1
    h = round(s * (0.5 if s <= 24 else 0.45))
    h -= (s - h) % 2
    return w, m, mw, m + mw + gap, inner - mw, (s - h) // 2, h


def draw(s):
    w, mx, mw, cx, cw, y, h = layout(s)
    n = s * K
    tile, m, c = (Image.new("L", (n, n), 0) for _ in range(3))
    ImageDraw.Draw(tile).rounded_rectangle((0, 0, n - 1, n - 1), round(n * 0.22), fill=255)
    box = lambda x0, y0, x1, y1: (round(x0 * K), round(y0 * K), round(x1 * K) - 1, round(y1 * K) - 1)
    d = ImageDraw.Draw(m)
    d.rectangle(box(mx, y, mx + w, y + h), fill=255)
    d.rectangle(box(mx + mw - w, y, mx + mw, y + h), fill=255)
    mid, low, t = mx + mw / 2, y + h * 0.72, w * 0.56
    for a, b in ((mx, 1), (mx + mw, -1)):
        d.polygon([(px * K, py * K) for px, py in ((a, y), (a + b * w * 1.12, y), (mid + b * t, low), (mid - b * t, low))], fill=255)
    d = ImageDraw.Draw(c)
    r = min(cw, h) * 0.5
    d.rounded_rectangle(box(cx, y, cx + cw, y + h), round(r * K), fill=255)
    d.rounded_rectangle(box(cx + w, y + w, cx + cw - w, y + h - w), round(max(r - w, 0.4) * K), fill=0)
    o = max(1, round(h * 0.17))                 # the opening of the C
    d.rectangle(box(cx + cw / 2, s / 2 - o, cx + cw, s / 2 + o), fill=0)
    small = lambda im: im.resize((s, s), Image.BOX)
    img = Image.new("RGB", (s, s), TILE)
    img.paste(WHITE, mask=small(m))
    img.paste(BLUE, mask=small(c))
    img.putalpha(small(tile))
    return img


def main(path):
    pngs = []
    for s in SIZES:
        b = io.BytesIO()
        draw(s).save(b, "PNG", optimize=True)
        pngs.append((s, b.getvalue()))
    off, head, body = 6 + 16 * len(pngs), struct.pack("<HHH", 0, 1, len(pngs)), b""
    for s, p in pngs:
        head += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(p), off + len(body))
        body += p
    Path(path).write_bytes(head + body)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "merchant_check.ico")
