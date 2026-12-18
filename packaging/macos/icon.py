"""Draw the Outweir flow mark and its monochrome menu bar version. Needs Pillow.
Two opposing channels form an S, separated by the narrow opening of a gate.
Usage: icon.py OUT.png TRAY.rgba
"""
import sys
from PIL import Image, ImageDraw

COBALT = "#365eea"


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


def mark(size, color):
    im = Image.new("RGBA", (size, size))
    d = ImageDraw.Draw(im)
    k = size / 1024
    points = [(692, 326), (438, 326)]
    points += curve((438, 326), (276, 326), (276, 512), (438, 512))
    points += [(586, 512)]
    points += curve((586, 512), (748, 512), (748, 698), (586, 698))
    points += [(332, 698)]
    d.line([(x*k, y*k) for x, y in points], fill=color, width=round(88*k), joint="curve")
    # Fill the joins explicitly; Pillow's curved wide lines leave hairline seams.
    for x, y in points:
        d.ellipse(((x-44)*k, (y-44)*k, (x+44)*k, (y+44)*k), fill=color)
    # Negative space at the gate splits the flow into two channels.
    d.rectangle((494*k, 448*k, 530*k, 576*k), fill=(0, 0, 0, 0))
    return im


def draw(size):
    im = Image.new("RGBA", (size, size))
    d = ImageDraw.Draw(im)
    k = size / 1024
    d.rounded_rectangle((100*k, 100*k, 924*k, 924*k), 185*k, fill=COBALT)
    im.alpha_composite(mark(size, "#ffffff"))
    return im


if __name__ == "__main__":
    draw(4096).resize((1024, 1024), Image.Resampling.LANCZOS).save(sys.argv[1])
    # macOS supplies the color. Retain a generous, consistent template margin.
    tray = mark(4096, "#000000").crop((1008, 1008, 3088, 3088))
    tray = tray.resize((44, 44), Image.Resampling.LANCZOS)
    with open(sys.argv[2], "wb") as out:
        out.write(tray.tobytes())
