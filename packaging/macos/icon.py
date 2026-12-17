"""Draws the app icon, a gate lowered into water, and its menu bar version. Needs Pillow.
Usage: icon.py OUT.png TRAY.rgba"""
import sys
from PIL import Image, ImageDraw


def draw(size, background, gate, water):
    im = Image.new("RGBA", (size, size))
    d = ImageDraw.Draw(im)
    k = size / 1024
    if background:
        d.rounded_rectangle((100 * k, 100 * k, 924 * k, 924 * k), 185 * k, fill=background)

    def box(x0, y0, x1, y1, fill, r=18):
        d.rounded_rectangle((x0 * k, y0 * k, x1 * k, y1 * k), r * k, fill=fill)

    box(272, 250, 326, 774, gate)
    box(698, 250, 752, 774, gate)
    box(272, 250, 752, 304, gate)
    box(485, 304, 539, 400, gate, 0)
    box(362, 388, 662, 620, gate)
    for y in 656, 720:
        box(362, y, 662, y + 30, water, 15)
    return im


draw(4096, "#0b6e66", "#ffffff", "#5cc4b8").resize((1024, 1024), Image.LANCZOS).save(sys.argv[1])
# macOS recolours this one, so only its shape matters. 44 pixels square, raw.
tray = draw(4096, None, "#000000", "#000000").crop((712, 712, 3384, 3384)).resize((44, 44), Image.LANCZOS)
open(sys.argv[2], "wb").write(tray.tobytes())
