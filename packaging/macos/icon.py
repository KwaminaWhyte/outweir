"""Draw the Outweir mark and its monochrome menu bar version. Needs Pillow.
An O with a weir across it, and one stream let through the gate.
`app/assets/flow.svg` is the same drawing; change both together.
Usage: icon.py OUT.png TRAY.rgba
"""
import sys
from PIL import Image, ImageDraw

COBALT = "#365eea"
CLEAR = (0, 0, 0, 0)
# The two banks of the stream, from the gate down into the ring, as cubics.
LEFT = [((488, 552), (488, 612), (416, 622), (424, 672)),
        ((424, 672), (430, 712), (392, 734), (356, 762))]
RIGHT = [((536, 552), (536, 600), (498, 612), (524, 652)),
         ((524, 652), (554, 698), (664, 668), (704, 716))]
# The menu bar version has no gate: a gap in the weir, and a wider stream below it.
PLAIN_LEFT = [((476, 552), (476, 612), (416, 622), (424, 672)), LEFT[1]]
PLAIN_RIGHT = [((548, 552), (548, 600), (510, 612), (536, 652)),
               ((536, 652), (566, 698), (664, 668), (704, 716))]


def curve(start, c1, c2, end):
    """Sample one cubic so the source stays independent of SVG renderers."""
    points = []
    for n in range(65):
        t = n / 64
        u = 1 - t
        points.append(tuple(u**3 * start[i] + 3 * u*u*t * c1[i]
                            + 3 * u*t*t * c2[i] + t**3 * end[i]
                            for i in range(2)))
    return points


def mark(size, color, gate=True):
    im = Image.new("RGBA", (size, size))
    d = ImageDraw.Draw(im)
    k = size / 1024

    def box(*xy):
        return tuple(v * k for v in xy)

    d.ellipse(box(212, 212, 812, 812), fill=color)
    d.ellipse(box(312, 312, 712, 712), fill=CLEAR)
    gap = (432, 592) if gate else (476, 548)
    d.rectangle(box(300, 472, gap[0], 552), fill=color)
    d.rectangle(box(gap[1], 472, 724, 552), fill=color)
    if gate:
        d.rounded_rectangle(box(462, 472, 562, 580), 13 * k, fill=color)
        d.rectangle(box(488, 498, 536, 580), fill=CLEAR)
        d.rectangle(box(462, 552, 562, 580), fill=CLEAR)
    left, right = (LEFT, RIGHT) if gate else (PLAIN_LEFT, PLAIN_RIGHT)
    points = [p for c in left for p in curve(*c)] + [(512, 790)]
    points += [p for c in reversed(right) for p in reversed(curve(*c))]
    d.polygon([(x * k, y * k) for x, y in points], fill=color)
    return im


def draw(size):
    im = Image.new("RGBA", (size, size))
    d = ImageDraw.Draw(im)
    k = size / 1024
    d.rounded_rectangle((100*k, 100*k, 924*k, 924*k), 185*k, fill="#ffffff")
    im.alpha_composite(mark(size, COBALT))
    return im


if __name__ == "__main__":
    draw(4096).resize((1024, 1024), Image.Resampling.LANCZOS).save(sys.argv[1])
    # macOS supplies the color. Retain a generous, consistent template margin.
    tray = mark(4096, "#000000", gate=False).crop((736, 736, 3360, 3360))
    tray = tray.resize((44, 44), Image.Resampling.LANCZOS)
    with open(sys.argv[2], "wb") as out:
        out.write(tray.tobytes())
