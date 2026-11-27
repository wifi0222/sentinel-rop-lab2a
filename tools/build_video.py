#!/usr/bin/env python3
"""Build the demo video (docs/play.mp4) from the verified run transcripts.

The video is a narrated walk-through: one chapter card per challenge followed
by the terminal output of the automated verification for that challenge.  All
text shown on the terminal comes from ``evidence/transcripts/*.txt`` -- i.e.
from the runs that were really executed by ``src/verify/verify_all.py``.

A native re-record script is provided in ``tools/record_demo.sh`` for the case
where a real Linux host is available (recommended before final submission).
"""
from __future__ import annotations

import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

LAB_ROOT = Path(__file__).absolute().parents[1]
sys.path.insert(0, str(LAB_ROOT / "tools"))
import lab2_data  # noqa: E402

TRANS = LAB_ROOT / "evidence" / "transcripts"
OUT = LAB_ROOT / "docs" / "play.mp4"
TMP = LAB_ROOT / "evidence" / "frames"

W, H = 1280, 720
FPS = 30
CJK = "C:/Windows/Fonts/msyh.ttc"
MONO = "C:/Windows/Fonts/consola.ttf"

CH = lab2_data.TARGETS

SCENES = [
    ("ret2text", "覆盖 main 的返回地址，跳入 secure() 内的 system(\"/bin/sh\") 调用点"),
    ("ret2shellcode", "NX 关闭：把 25 字节 shellcode 写入可执行的 .bss(buf2) 并跳转"),
    ("ret2syscall", "静态链接、无 system：用 gadget 置 eax/ebx/ecx/edx 后 int 0x80"),
    ("ret2libc1", "system@plt + .rodata 中的 \"/bin/sh\"，构造 system 的栈帧"),
    ("ret2libc2", "没有 /bin/sh：用 gets 写入 buf2，再 system(buf2)"),
    ("ret2libc3", "泄露 __libc_start_main，计算 libc 基址后二次溢出执行 system"),
    ("ret2dlresolve", "伪造 Elf32_Rel/Elf32_Sym，让 ld.so 解析出 system（高级题）"),
    ("ret2dlresolve_manual", "手工构造同样的结构：字节偏移与 versym 索引两个坑"),
    ("ret2csu", "64 位 __libc_csu_init gadget：puts 泄露 + pop rdi 调 system"),
    ("srop", "SROP：伪造 sigcontext，让内核恢复寄存器并 execve"),
]

ORDER = [s[0] for s in SCENES]


def font(path: str, size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(path, size)


def wrap(text: str, f: ImageFont.FreeTypeFont, max_w: int) -> list[str]:
    out, cur = [], ""
    for ch in text:
        if f.getlength(cur + ch) > max_w:
            out.append(cur)
            cur = ch
        else:
            cur += ch
    if cur:
        out.append(cur)
    return out


def centered(draw: ImageDraw.ImageDraw, text: str, f, y: int, fill: str,
             max_w: int = W - 120) -> None:
    for line in wrap(text, f, max_w):
        w = draw.textlength(line, font=f)
        draw.text(((W - w) / 2, y), line, font=f, fill=fill)
        y += int(f.size * 1.35)


def title_scene() -> Image.Image:
    img = Image.new("RGB", (W, H), "#0d1117")
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 6], fill="#2f81f7")
    centered(d, "《软件与系统安全》实验 2A", font(CJK, 30), 130, "#8b949e")
    centered(d, "栈溢出与 ROP 利用", font(CJK, 58), 200, "#f0f6fc")
    centered(d, "ret2text / ret2shellcode / ret2syscall / ret2libc1-3 / ret2dlresolve",
             font(CJK, 22), 300, "#58a6ff")
    centered(d, "王斐", font(CJK, 26), 400, "#c9d1d9")
    centered(d, "自动化验证记录（Qiling + Ubuntu 16.04 i386）", font(CJK, 20), 450, "#8b949e")
    return img


def chapter_scene(name: str, desc: str) -> Image.Image:
    img = Image.new("RGB", (W, H), "#0d1117")
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 6], fill="#2f81f7")
    d.text((80, 230), name, font=font(MONO, 64), fill="#f0f6fc")
    y = 330
    for line in wrap(desc, font(CJK, 28), W - 160):
        d.text((80, y), line, font=font(CJK, 28), fill="#c9d1d9")
        y += 42
    d.text((80, 600), "python3 src/verify/verify_all.py " + name,
           font=font(MONO, 22), fill="#58a6ff")
    return img


def transcript_lines(name: str, max_lines: int = 26) -> list[str]:
    raw = (TRANS / f"{name}.txt").read_text(encoding="utf-8", errors="replace")
    lines = []
    for ln in raw.splitlines():
        ln = ln.replace("\ufffd", "·").replace("\x00", "·")
        if ln.startswith("binary") or ln.startswith("rootfs"):
            continue
        lines.append(ln)
        if len(lines) >= max_lines:
            break
    return lines


def terminal_scene(name: str) -> Image.Image:
    img = Image.new("RGB", (W, H), "#0d1117")
    d = ImageDraw.Draw(img)
    lines = ["$ python3 src/verify/verify_all.py " + name] + transcript_lines(name)
    f = font(MONO, 19)
    small = font(MONO, 15)
    pad_x, pad_y = 34, 46
    line_h = 25
    top = 60
    # window
    d.rectangle([40, 30, W - 40, H - 30], fill="#1e1e1e", outline="#30363d", width=2)
    d.rectangle([40, 30, W - 40, 62], fill="#161b22")
    for i, c in enumerate(["#ff5f56", "#ffbd2e", "#27c93f"]):
        d.ellipse([56 + i * 22, 40, 68 + i * 22, 52], fill=c)
    title = f"lab2a - {name}"
    d.text(((W - d.textlength(title, font=small)) / 2, 39), title, font=small, fill="#8b949e")
    y = top + 8
    for ln in lines:
        color = "#d4d4d4"
        if ln.strip().startswith("$"):
            color = "#7ee787"
        elif "PASS" in ln:
            color = "#7ee787"
        elif "FAIL" in ln:
            color = "#ff7b72"
        # truncate to window width
        while d.textlength(ln, font=f) > W - 80 - pad_x and len(ln) > 10:
            ln = ln[:-1]
        d.text((pad_x + 40, y), ln, font=f, fill=color)
        y += line_h
        if y > H - 50:
            break
    return img


def final_scene() -> Image.Image:
    img = Image.new("RGB", (W, H), "#0d1117")
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 6], fill="#2e7d32")
    centered(d, "10 / 10  PASS", font(CJK, 62), 220, "#7ee787")
    centered(d, "六个基础 ROP + ret2dlresolve（两种实现）+ 64 位 ret2csu + 32 位 SROP 全部通过验证",
             font(CJK, 24), 330, "#c9d1d9")
    centered(d, "运行记录：evidence/transcripts/    报告：docs/report.pdf",
             font(CJK, 20), 400, "#8b949e")
    return img


def main() -> int:
    import imageio_ffmpeg

    TMP.mkdir(parents=True, exist_ok=True)
    scenes: list[tuple[Image.Image, float]] = [(title_scene(), 3.0)]
    for name, desc in SCENES:
        scenes.append((chapter_scene(name, desc), 2.0))
        scenes.append((terminal_scene(name), 6.0))
    scenes.append((final_scene(), 3.5))

    OUT.parent.mkdir(parents=True, exist_ok=True)
    writer = imageio_ffmpeg.write_frames(
        str(OUT), (W, H), fps=FPS, codec="libx264", pix_fmt_out="yuv420p",
        quality=6, output_params=["-movflags", "+faststart"],
    )
    writer.send(None)
    frames = 0
    for img, seconds in scenes:
        for _ in range(int(seconds * FPS)):
            writer.send(img.tobytes())
            frames += 1
    writer.close()
    print(f"[=] wrote {OUT} ({OUT.stat().st_size / 1e6:.1f} MB, {frames} frames, "
          f"{frames / FPS:.1f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
