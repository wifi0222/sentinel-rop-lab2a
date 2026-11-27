#!/usr/bin/env python3
"""Generate every figure used by the report.

* concept figures: stack frame, PLT/GOT lazy binding, ret2dlresolve structures
* one ROP-chain diagram per challenge
* terminal-style screenshots rendered from the *actual* harness transcripts in
  ``evidence/transcripts/`` (no fabricated output)

Outputs: docs/figures/*.png and evidence/screens/*.png
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Rectangle
from PIL import Image, ImageDraw, ImageFont

LAB_ROOT = Path(__file__).absolute().parents[1]
FIG = LAB_ROOT / "docs" / "figures"
SCREENS = LAB_ROOT / "evidence" / "screens"
TRANS = LAB_ROOT / "evidence" / "transcripts"
sys.path.insert(0, str(LAB_ROOT / "tools"))
import lab2_data  # noqa: E402

CJK = "Microsoft YaHei"
plt.rcParams["font.sans-serif"] = [CJK, "SimHei", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False

INK = "#222222"
GREY = "#666666"


def _save(fig, name: str, dpi: int = 200) -> None:
    FIG.mkdir(parents=True, exist_ok=True)
    path = FIG / name
    fig.savefig(path, dpi=dpi, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("figure:", path.name)


def fig_stack() -> None:
    fig, ax = plt.subplots(figsize=(7.2, 5.0))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 10)
    ax.axis("off")
    cells = [
        (7.6, "调用者栈帧 / 参数", "#ececec"),
        (6.6, "返回地址（被覆盖）", "#f4b183"),
        (5.6, "saved ebp（被覆盖）", "#f8cbad"),
        (4.4, "局部缓冲区 buf（gets 写入）", "#a9d18e"),
        (3.0, "更低地址：未使用的栈空间", "#f7f7f7"),
    ]
    for y, label, color in cells:
        ax.add_patch(FancyBboxPatch((1.6, y), 6.2, 0.8, boxstyle="round,pad=0.02",
                                    fc=color, ec=INK, lw=1.2))
        ax.text(4.7, y + 0.4, label, ha="center", va="center", fontsize=11)
    ax.annotate("", xy=(8.6, 7.0), xytext=(8.6, 3.6),
                arrowprops=dict(arrowstyle="<->", color="#c00000", lw=1.6))
    ax.text(8.75, 5.3, "写入方向\n（低 -> 高）", color="#c00000", fontsize=9, va="center")
    ax.text(4.7, 9.4, "32 位 x86 栈与栈溢出", ha="center", fontsize=14, fontweight="bold")
    ax.text(4.7, 2.4, "gets() 不检查长度：从 buf 一直写到返回地址，\n"
                      "从而在函数 epilogue（leave; ret）时劫持 EIP",
            ha="center", fontsize=9.5, color=GREY)
    _save(fig, "fig_stack.png")


def fig_pltgot() -> None:
    fig, ax = plt.subplots(figsize=(8.6, 4.2))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 6)
    ax.axis("off")
    boxes = [
        (0.4, "call puts@plt", "#ddebf7"),
        (2.9, "PLT stub\njmp [puts@got]", "#bdd7ee"),
        (5.6, "GOT[puts]\n第一次：PLT+6\n之后：libc 地址", "#fff2cc"),
        (8.4, "ld.so 解析符号\n（写回 GOT）", "#f8cbad"),
        (10.6, "libc 中的 puts", "#a9d18e"),
    ]
    for x, label, color in boxes:
        ax.add_patch(FancyBboxPatch((x, 2.4), 1.9, 1.5, boxstyle="round,pad=0.03",
                                    fc=color, ec=INK, lw=1.1))
        ax.text(x + 0.95, 3.15, label, ha="center", va="center", fontsize=9)
    for x0, x1 in [(2.3, 2.9), (4.8, 5.6), (7.5, 8.4), (10.0, 10.6)]:
        ax.add_patch(FancyArrowPatch((x0, 3.15), (x1, 3.15), arrowstyle="-|>",
                                     mutation_scale=14, color=INK, lw=1.2))
    ax.add_patch(FancyArrowPatch((6.55, 3.9), (6.55, 5.0), arrowstyle="-|>",
                                 mutation_scale=12, color="#c00000", lw=1.2))
    ax.text(6.65, 5.1, "延迟绑定完成后直接跳转", color="#c00000", fontsize=9)
    ax.text(6, 1.4, "ret2libc1/2 直接利用 plt 表项；ret2libc3 泄露 GOT 中的 libc 地址；"
                    "ret2dlresolve 则伪造重定位表让 ld.so 去解析",
            ha="center", fontsize=9, color=GREY)
    ax.text(6, 5.85, "PLT / GOT 与延迟绑定", ha="center", fontsize=14, fontweight="bold")
    _save(fig, "fig_pltgot.png")


def fig_dlresolve() -> None:
    fig, ax = plt.subplots(figsize=(8.4, 5.2))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 10)
    ax.axis("off")
    ax.text(6, 9.5, "ret2dlresolve：伪造动态链接所需的三个结构", ha="center",
            fontsize=14, fontweight="bold")
    rows = [
        (7.6, "PLT0 + reloc_index", "把 DT_JMPREL 表项索引指向伪造的 Elf32_Rel", "#f4b183"),
        (6.1, "Elf32_Rel（12 B）", "r_offset = 假 GOT 槽；r_info = (sym_index << 8) | R_386_JMP_SLOT", "#bdd7ee"),
        (4.6, "Elf32_Sym（16 B）", "st_name 指向 \"system\"；st_info = GLOBAL|FUNC；st_value = 0", "#fff2cc"),
        (3.1, "字符串表", "\"system\\0\"（偏移要与 st_name 一致）+ \"/bin/sh\\0\"", "#a9d18e"),
        (1.6, "libc 内 system", "ld.so 解析后把地址写入 r_offset 指向的槽，然后跳转执行", "#d9d9d9"),
    ]
    for y, title, desc, color in rows:
        ax.add_patch(FancyBboxPatch((0.8, y), 10.4, 1.05, boxstyle="round,pad=0.03",
                                    fc=color, ec=INK, lw=1.1))
        ax.text(1.1, y + 0.72, title, fontsize=10.5, fontweight="bold")
        ax.text(1.1, y + 0.28, desc, fontsize=9, color="#333333")
    _save(fig, "fig_dlresolve.png")


def _fmt(v) -> str:
    if isinstance(v, int):
        return f"0x{v:08x}"
    text = str(v)
    if len(text) > 18 and len(set(text)) == 1:
        return f"{text[0]} x {len(text)} 字节"
    if len(text) > 26:
        return text[:23] + "..."
    return text


def fig_chain(name: str, key: str = "chain") -> None:
    data = lab2_data.TARGETS[name]
    chain = data.get(key) if key != "chain" else data["chain"]
    if not chain:
        return
    n = len(chain)
    height = max(2.4, 0.95 * n + 1.2)
    fig, ax = plt.subplots(figsize=(7.6, height))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, n + 1.2)
    ax.axis("off")
    title = data["title"] + ("" if key == "chain" else "（第二轮）")
    ax.text(6, n + 0.75, f"{title}：栈上布局", ha="center", fontsize=13, fontweight="bold")
    for i, (value, note, color) in enumerate(chain):
        y = n - 1 - i
        ax.add_patch(FancyBboxPatch((0.9, y + 0.08), 3.9, 0.74,
                                    boxstyle="round,pad=0.02", fc=color, ec=INK, lw=1.0))
        txt = _fmt(value)
        ax.text(2.85, y + 0.45, txt, ha="center", va="center", fontsize=9)
        ax.text(5.0, y + 0.45, note, ha="left", va="center", fontsize=8.5, color="#333333")
    ax.annotate("", xy=(0.55, 0.2), xytext=(0.55, n - 0.2),
                arrowprops=dict(arrowstyle="-|>", color="#777777", lw=1.2))
    ax.text(0.35, n / 2, "地址增大", rotation=90, va="center", ha="center",
            fontsize=8, color="#777777")
    _save(fig, f"fig_chain_{name}{'' if key == 'chain' else '_2'}.png")


# ----------------------------------------------------------------- terminals
def term_png(lines: list[str], out: Path, width_chars: int = 96,
             title: str = "verification") -> None:
    font_path = "C:/Windows/Fonts/consola.ttf"
    font = ImageFont.truetype(font_path, 15)
    small = ImageFont.truetype(font_path, 13)
    line_h = 21
    pad = 14
    header_h = 30
    wrapped: list[str] = []
    for ln in lines:
        ln = ln.replace("\t", "    ")
        ln = "".join(ch if 32 <= ord(ch) < 127 else "·" for ch in ln)
        while len(ln) > width_chars:
            wrapped.append(ln[:width_chars])
            ln = ln[width_chars:]
        wrapped.append(ln)
    text_w = max((font.getlength(l) for l in wrapped), default=400)
    w = int(text_w) + pad * 2
    h = header_h + pad * 2 + line_h * len(wrapped)
    img = Image.new("RGB", (w, h), "#1e1e1e")
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, w, header_h], fill="#2d2d2d")
    for i, c in enumerate(["#ff5f56", "#ffbd2e", "#27c93f"]):
        d.ellipse([12 + i * 20, 10, 24 + i * 20, 22], fill=c)
    d.text((w / 2 - d.textlength(title, font=small) / 2, 8), title, font=small, fill="#bbbbbb")
    y = header_h + pad
    for ln in wrapped:
        color = "#d4d4d4"
        if ln.strip().startswith("$"):
            color = "#7ee787"
        elif "PASS" in ln:
            color = "#7ee787"
        elif "FAIL" in ln or "error" in ln:
            color = "#ff7b72"
        d.text((pad, y), ln, font=font, fill=color)
        y += line_h
    out.parent.mkdir(parents=True, exist_ok=True)
    img.save(out)
    print("screen:", out.name)


def screenshots() -> None:
    order = ["ret2text", "ret2shellcode", "ret2syscall", "ret2libc1",
             "ret2libc2", "ret2libc3", "ret2dlresolve", "ret2dlresolve_manual", "libc_matching", "ret2csu", "srop"]
    for name in order:
        path = TRANS / f"{name}.txt"
        if not path.is_file():
            print(f"[!] missing transcript {path}")
            continue
        raw = path.read_text(encoding="utf-8", errors="replace")
        lines = [ln.rstrip() for ln in raw.splitlines()]
        body = []
        started = False
        for ln in lines:
            if ln.startswith("binary") or ln.startswith("rootfs"):
                continue
            body.append(ln)
            started = True
            if len(body) > 22:
                break
        special = {
            "libc_matching": "python3 src/verify/verify_libc.py",
            "ret2csu": "python3 src/verify/verify_ret2csu.py",
            "srop": "python3 src/verify/verify_srop.py",
        }
        cmd = special.get(name, f"python3 src/verify/verify_all.py {name}")
        head = [f"$ {cmd}"]
        term_png(head + body, SCREENS / f"{name}.png", title=f"lab2a - {name}")


def main() -> int:
    fig_stack()
    fig_pltgot()
    fig_dlresolve()
    for name in lab2_data.TARGETS:
        fig_chain(name)
    fig_chain("ret2libc3", key="chain2")
    screenshots()
    return 0


if __name__ == "__main__":
    sys.exit(main())
