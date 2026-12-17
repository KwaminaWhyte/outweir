"""Draws the app icon: a gate lowered into water. Needs Pillow. Usage: icon.py OUT.png"""
import sys
from PIL import Image, ImageDraw

S = 4096
im = Image.new("RGBA", (S, S))
d = ImageDraw.Draw(im)
m = S * 100 // 1024
d.rounded_rectangle((m, m, S - m, S - m), S * 185 // 1024, fill="#0b6e66")


def box(x0, y0, x1, y1, fill, r=18):
    k = S / 1024
    d.rounded_rectangle((x0 * k, y0 * k, x1 * k, y1 * k), r * k, fill=fill)


box(272, 250, 326, 774, "#ffffff")
box(698, 250, 752, 774, "#ffffff")
box(272, 250, 752, 304, "#ffffff")
box(485, 304, 539, 400, "#ffffff", 0)
box(362, 388, 662, 620, "#ffffff")
for y, color in (656, "#5cc4b8"), (720, "#5cc4b8"):
    box(362, y, 662, y + 30, color, 15)
im.resize((1024, 1024), Image.LANCZOS).save(sys.argv[1])
