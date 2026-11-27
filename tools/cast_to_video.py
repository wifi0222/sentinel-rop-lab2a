#!/usr/bin/env python3
"""Convert a terminal recording into the demo MP4.

Accepts either
  * an asciinema v2 cast (``asciinema rec demo.cast``), or
  * a ``script(1)`` typescript (plain text; replayed with fixed timing).

This is the "plan B" pipeline: if a native Linux host records the run with
asciinema, this script turns it into docs/play_native.mp4 without re-running
anything, so the video keeps the real timing and output of the native session.

Usage:
    python tools/cast_to_video.py demo.cast -o docs/play_native.mp4
    python tools/cast_to_video.py session.log --plain
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

W, H = 1280, 720
FPS = 30
MONO = "C:/Windows/Fonts/consola.ttf"
CJK = "C:/Windows/Fonts/msyh.ttc"


def parse_cast(path: Path) -> list[tuple[float, str]]:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not lines:
        return []
    first = lines[0].strip()
    events: list[tuple[float, str]] = []
    if first.startswith("{") and '"version"' in first:
        for ln in lines[1:]:
            try:
                t, kind, text = json.loads(ln)
            except Exception:
                continue
            if kind == "o":
                events.append((float(t), text))
    else:
        step = 0.08
        t = 0.0
        for ln in lines:
            events.append((t, ln + "\n"))
            t += step
    return events


def load_font(size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(MONO, size)


def render(lines: list[str], title: str, font_size: int = 20) -> Image.Image:
    img = Image.new("RGB", (W, H), "#0d1117")
    d = ImageDraw.Draw(img)
    f = load_font(font_size)
    small = load_font(15)
    d.rectangle([40, 24, W - 40, H - 24], fill="#1e1e1e", outline="#30363d", width=2)
    d.rectangle([40, 24, W - 40, 56], fill="#161b22")
    for i, c in enumerate(["#ff5f56", "#ffbd2e", "#27c93f"]):
        d.ellipse([56 + i * 22, 34, 68 + i * 22, 46], fill=c)
    d.text(((W - d.textlength(title, font=small)) / 2, 33), title, font=small, fill="#8b949e")
    y = 72
    line_h = font_size + 6
    max_lines = (H - 96) // line_h
    for ln in lines[-max_lines:]:
        color = "#d4d4d4"
        if ln.strip().startswith("$"):
            color = "#7ee787"
        elif "PASS" in ln:
            color = "#7ee787"
        elif "FAIL" in ln or "error" in ln.lower():
            color = "#ff7b72"
        while d.textlength(ln, font=f) > W - 120 and len(ln) > 4:
            ln = ln[:-1]
        d.text((60, y), ln, font=f, fill=color)
        y += line_h
    return img


def build(events: list[tuple[float, str]], out: Path, title: str, speed: float = 1.0) -> None:
    import imageio_ffmpeg

    if not events:
        raise SystemExit("[!] empty recording")
    if speed != 1.0:
        events = [(t / speed, s) for t, s in events]
    end = events[-1][0] + 2.0
    writer = imageio_ffmpeg.write_frames(
        str(out), (W, H), fps=FPS, codec="libx264", pix_fmt_out="yuv420p",
        quality=6, output_params=["-movflags", "+faststart"])
    writer.send(None)
    buffer = ""
    idx = 0
    cached = None
    frames = 0
    t = 0.0
    while t <= end:
        changed = False
        while idx < len(events) and events[idx][0] <= t:
            buffer += events[idx][1]
            idx += 1
            changed = True
        if changed or cached is None:
            lines = buffer.split("\n")
            cached = render(lines, title)
        writer.send(cached.tobytes())
        frames += 1
        t += 1.0 / FPS
    writer.close()
    print(f"[=] wrote {out} ({out.stat().st_size / 1e6:.1f} MB, {frames} frames, {end:.1f}s)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cast", type=Path)
    ap.add_argument("-o", "--out", type=Path, default=Path("docs/play_native.mp4"))
    ap.add_argument("--plain", action="store_true", help="treat input as a script(1) typescript")
    ap.add_argument("--title", default="lab2a - native run")
    ap.add_argument("--speed", type=float, default=1.0,
                    help="playback speed factor (<1 = slower)")
    args = ap.parse_args()
    events = parse_cast(args.cast)
    build(events, args.out, args.title, args.speed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
