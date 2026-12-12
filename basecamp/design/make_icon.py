#!/usr/bin/env python3
"""Draw the app icon: five observers on a ring, three of them (gold) attesting to the check.

Writes design/icon-1024.png (master) and src/icons/icon.png (256 px, the size Basecamp and the
catalogue use). Needs Pillow. Run from basecamp/: python3 design/make_icon.py
"""
import math
import os

from PIL import Image, ImageDraw

S = 1024
BG = (27, 31, 39, 255)
WHITE = (236, 239, 244, 255)
GOLD = (219, 166, 74, 255)
DIM = (91, 98, 112, 255)
RING = (52, 58, 70, 255)


def circle(d, cx, cy, r, **kw):
    d.ellipse([cx - r, cy - r, cx + r, cy + r], **kw)


def check(d, cx, cy, size, width, color):
    p1 = (cx - size * 0.50, cy + size * 0.02)
    p2 = (cx - size * 0.14, cy + size * 0.36)
    p3 = (cx + size * 0.55, cy - size * 0.38)
    d.line([p1, p2, p3], fill=color, width=width, joint="curve")
    for p in (p1, p3):
        circle(d, p[0], p[1], width / 2, fill=color)


def draw():
    im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([0, 0, S - 1, S - 1], radius=230, fill=BG)
    cx = cy = 512
    r = 300
    circle(d, cx, cy, r, outline=RING, width=12)
    pts = [(cx + r * math.cos(math.radians(-90 + 72 * k)), cy + r * math.sin(math.radians(-90 + 72 * k)))
           for k in range(5)]
    gold = {0, 1, 4}
    for k in gold:
        x, y = pts[k]
        dx, dy = cx - x, cy - y
        length = math.hypot(dx, dy)
        d.line([(x + dx / length * 60, y + dy / length * 60), (cx - dx / length * 150, cy - dy / length * 150)],
               fill=GOLD, width=16)
    for k, (x, y) in enumerate(pts):
        circle(d, x, y, 50, fill=GOLD if k in gold else DIM)
    circle(d, cx, cy, 140, fill=WHITE)
    check(d, cx, cy + 8, 170, 42, BG)
    return im


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    master = draw()
    master.save(os.path.join(here, "icon-1024.png"))
    master.resize((256, 256), Image.LANCZOS).save(os.path.join(here, "..", "src", "icons", "icon.png"))
    print("wrote design/icon-1024.png and src/icons/icon.png")
