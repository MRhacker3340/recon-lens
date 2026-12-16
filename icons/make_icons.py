"""Draws the Recon Lens icon (lens + radar sweep) at 1024 px and downsamples to the sizes browsers need.
Run: python3 icons/make_icons.py   (needs Pillow)"""
import math
from pathlib import Path
from PIL import Image, ImageDraw

S = 1024
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)
d.rounded_rectangle((0, 0, S - 1, S - 1), radius=220, fill=(24, 20, 38, 255))  # dark tile

cx, cy, r = 430, 430, 270  # lens centre/radius
# radar sweep: a wedge fading from bright to transparent inside the glass
sweep = Image.new("RGBA", (S, S), (0, 0, 0, 0))
sd = ImageDraw.Draw(sweep)
for i in range(100):
    a = 235 * (1 - i / 100) ** 1.4
    sd.pieslice((cx - r, cy - r, cx + r, cy + r), -60 - i, -59 - i, fill=(167, 139, 250, int(a)))
img.alpha_composite(sweep)
d = ImageDraw.Draw(img)
for k in (0.62, 0.3):  # range rings
    rr = r * k
    d.ellipse((cx - rr, cy - rr, cx + rr, cy + rr), outline=(167, 139, 250, 110), width=12)
d.line((cx, cy, cx + r * math.cos(math.radians(-60)), cy + r * math.sin(math.radians(-60))), fill=(221, 214, 254, 255), width=26)
bx, by = cx + r * 0.5 * math.cos(math.radians(-100)), cy + r * 0.5 * math.sin(math.radians(-100))
d.ellipse((bx - 34, by - 34, bx + 34, by + 34), fill=(52, 211, 153, 255))  # target blip, just behind the sweep
# handle, then the lens ring on top
h0 = cx + (r + 30) * 0.7071
d.line((h0, h0, 880, 880), fill=(139, 92, 246, 255), width=130)
d.ellipse((880 - 65, 880 - 65, 880 + 65, 880 + 65), fill=(139, 92, 246, 255))
d.ellipse((cx - r, cy - r, cx + r, cy + r), outline=(139, 92, 246, 255), width=78)

out = Path(__file__).parent
for size in (16, 32, 48, 128):
    img.resize((size, size), Image.LANCZOS).save(out / f"icon-{size}.png")
img.resize((512, 512), Image.LANCZOS).save(out / "icon-512.png")  # for README / sharing
