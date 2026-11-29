#!/usr/bin/env python3
"""Turn time-stamped screencast frames into a GIF at a fixed frame rate (called by screenshots.mjs gif).

  python scripts/make_gif.py <framedir> <out.gif> [fps] [width]

<framedir> holds JPEG frames and frames.json: [{"file", "t" (seconds), "scene"}, ...]. Needs Pillow.
"""
import json
import os
import sys

from PIL import Image


def main():
    frame_dir, out = sys.argv[1], sys.argv[2]
    fps = float(sys.argv[3]) if len(sys.argv) > 3 else 8
    width = int(sys.argv[4]) if len(sys.argv) > 4 else 880
    frames = json.load(open(os.path.join(frame_dir, "frames.json")))
    scenes = []
    for f in frames:
        if not scenes or scenes[-1][0] != f["scene"]:
            scenes.append((f["scene"], []))
        scenes[-1][1].append(f)

    def load(f):
        im = Image.open(os.path.join(frame_dir, f["file"])).convert("RGB")
        return im.resize((width, round(im.height * width / im.width)), Image.LANCZOS)

    # One palette for every frame, built from a sample of all scenes. Identical palettes let the GIF store only
    # the changed region of each frame: per-frame palettes made the same recording 10 times larger.
    sample = [load(f) for _, fs in scenes for f in fs[:: max(1, len(fs) // 6)]]
    sheet = Image.new("RGB", (width, sum(s.height for s in sample)))
    y = 0
    for s in sample:
        sheet.paste(s, (0, y))
        y += s.height
    palette = sheet.quantize(colors=255, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)

    images = []
    for name, fs in scenes:
        # The screencast only sends a frame when the page repaints; hold the last one in between.
        t, end, i = fs[0]["t"], fs[-1]["t"], 0
        while t <= end:
            while i + 1 < len(fs) and fs[i + 1]["t"] <= t:
                i += 1
            images.append(load(fs[i]).quantize(palette=palette, dither=Image.Dither.NONE))
            t += 1 / fps
    images[0].save(out, save_all=True, append_images=images[1:], duration=round(1000 / fps), loop=0,
                   optimize=True, disposal=1)
    print(f"saved {out}: {len(images)} frames, {os.path.getsize(out) / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
