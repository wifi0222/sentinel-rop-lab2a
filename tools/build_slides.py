#!/usr/bin/env python3
"""Build the 5-minute defense deck (docs/slides.pptx).

12 slides, 16:9, dark theme consistent with the demo video.  Every number comes
from the same sources as the report (bin/libc_db.json, evidence/analysis).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

LAB_ROOT = Path(__file__).absolute().parents[1]
FIG = LAB_ROOT / "docs" / "figures"
SCREENS = LAB_ROOT / "evidence" / "screens"
OUT = LAB_ROOT / "docs" / "slides.pptx"

BG = RGBColor(0x0D, 0x11, 0x17)
PANEL = RGBColor(0x16, 0x1B, 0x22)
INK = RGBColor(0xF0, 0xF6, 0xFC)
MUTED = RGBColor(0x8B, 0x94, 0x9E)
ACCENT = RGBColor(0x2F, 0x81, 0xF7)
GREEN = RGBColor(0x7E, 0xE7, 0x87)
ORANGE = RGBColor(0xF4, 0xB1, 0x83)

W, H = Inches(13.333), Inches(7.5)
FONT = "Microsoft YaHei"
MONO = "Consolas"


def new_deck() -> Presentation:
    prs = Presentation()
    prs.slide_width, prs.slide_height = W, H
    return prs


def blank(prs: Presentation):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    bg = s.background.fill
    bg.solid()
    bg.fore_color.rgb = BG
    return s


def text(slide, x, y, w, h, runs, size=18, color=INK, bold=False, font=FONT,
         align=PP_ALIGN.LEFT, spacing=1.1):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = 1
    if isinstance(runs, str):
        runs = [runs]
    for i, item in enumerate(runs):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = spacing
        run = p.add_run()
        run.text = item
        run.font.size = Pt(size)
        run.font.bold = bold
        run.font.name = font
        run.font.color.rgb = color
    return box


def header(slide, title: str, kicker: str = "") -> None:
    bar = slide.shapes.add_shape(1, 0, 0, W, Inches(0.09))
    bar.fill.solid()
    bar.fill.fore_color.rgb = ACCENT
    bar.line.fill.background()
    if kicker:
        text(slide, 0.6, 0.25, 12, 0.35, kicker, size=12, color=MUTED)
    text(slide, 0.6, 0.5, 12.1, 0.8, title, size=28, bold=True)


def footer(slide, page: int, total: int = 12) -> None:
    text(slide, 11.6, 6.95, 1.4, 0.3, f"{page} / {total}", size=10,
         color=MUTED, align=PP_ALIGN.RIGHT)


def bullets(slide, x, y, w, h, items, size=16, color=INK, gap=0.08):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(gap * 72)
        if item.startswith("##"):
            run = p.add_run()
            run.text = item[2:].strip()
            run.font.size = Pt(size + 3)
            run.font.bold = True
            run.font.name = FONT
            run.font.color.rgb = ACCENT
            continue
        run = p.add_run()
        run.text = "· " + item
        run.font.size = Pt(size)
        run.font.name = FONT
        run.font.color.rgb = color
    return box


def picture(slide, path: Path, x, y, w, h) -> None:
    """Insert an image scaled to fit inside the given box, centered."""
    if not path.is_file():
        return
    iw, ih = Image.open(path).size
    scale = min(w / iw, h / ih)
    pw, ph = iw * scale, ih * scale
    slide.shapes.add_picture(str(path), Inches(x + (w - pw) / 2),
                             Inches(y + (h - ph) / 2), Inches(pw), Inches(ph))


def table(slide, x, y, w, h, rows, col_widths, size=12, header_fill=ACCENT):
    shape = slide.shapes.add_table(len(rows), len(rows[0]), Inches(x), Inches(y),
                                   Inches(w), Inches(h))
    tbl = shape.table
    for i, width in enumerate(col_widths):
        tbl.columns[i].width = Inches(width)
    for r, row in enumerate(rows):
        for c, val in enumerate(row):
            cell = tbl.cell(r, c)
            cell.text = ""
            p = cell.text_frame.paragraphs[0]
            run = p.add_run()
            run.text = str(val)
            run.font.size = Pt(size)
            run.font.name = FONT
            run.font.bold = (r == 0)
            run.font.color.rgb = RGBColor(0x0D, 0x11, 0x17) if r == 0 else INK
            cell.fill.solid()
            cell.fill.fore_color.rgb = header_fill if r == 0 else PANEL
    return shape


def notes(slide, text_: str) -> None:
    slide.notes_slide.notes_text_frame.text = text_


def build() -> Presentation:
    prs = new_deck()
    db = json.loads((LAB_ROOT / "bin" / "libc_db.json").read_text(encoding="utf-8"))

    # 1. title
    s = blank(prs)
    text(s, 0.9, 1.9, 11.5, 0.5, "《软件与系统安全》实验 2A", size=20, color=MUTED)
    text(s, 0.9, 2.4, 11.5, 1.2, "栈溢出与 ROP 利用", size=52, bold=True)
    text(s, 0.9, 3.6, 11.5, 0.6,
         "六个基础目标 + ret2dlresolve（自动 / 手工）+ 64 位 ret2csu + 32 位 SROP · 10/10 验证通过",
         size=20, color=ACCENT)
    text(s, 0.9, 5.9, 5, 0.4, "王斐", size=20)
    text(s, 0.9, 6.35, 8, 0.4, "2026-12 · 课程实验答辩", size=13, color=MUTED)
    notes(s, "开场 20 秒：这次实验做了 6 个基础题，并把高级题 ret2dlresolve 写了自动和手工两版；"
             "所有利用都通过自动化验证，报告里也记录了踩坑过程。")

    # 2. scope
    s = blank(prs)
    header(s, "任务与完成度", "Scope")
    bullets(s, 0.6, 1.5, 6.2, 5.2, [
        "## 基础 6 题",
        "ret2text / ret2shellcode / ret2syscall",
        "ret2libc1 / ret2libc2 / ret2libc3",
        "## 高级 1 题（两种实现）",
        "ret2dlresolve（2015-XDCTF-pwn200）",
        "手工伪造 Elf32_Rel / Elf32_Sym",
        "## 两个架构扩展",
        "64 位 ret2csu / 32 位 SROP",
        "## 工程化",
        "Qiling 仿真 + Docker 原生双环境",
        "10 个用例、逐项断言、SHA256 校验",
    ], size=15)
    table(s, 7.0, 1.55, 5.8, 2.6, [
        ["目标", "NX", "PIE", "Canary", "RELRO"],
        ["6 个基础", "5 开", "关", "无", "Partial"],
        ["ret2dlresolve", "开", "关", "无", "Partial"],
        ["libc", "—", "—", "—", "glibc 2.23"],
    ], [1.9, 0.9, 0.9, 1.2, 1.3], size=11)
    text(s, 7.0, 4.45, 5.8, 1.8,
         "评测口径：完成度 + 报告质量（How 比 What 重要）。\n"
         "本项目额外给出排错专章、libc 版本实验、CI 与答辩材料。",
         size=13, color=MUTED)
    notes(s, "30 秒：题目要求复现 4~5 种 ROP，我做满 6 种，并把高级题做成两种实现；"
             "保护矩阵说明除 ret2shellcode 外都开了 NX，迫使使用 ROP。")

    # 3. stack
    s = blank(prs)
    header(s, "原理：一次溢出如何劫持控制流", "Fundamentals")
    picture(s, FIG / "fig_stack.png", 0.5, 1.4, 6.4, 5.6)
    bullets(s, 7.2, 1.5, 5.6, 5.2, [
        "## 三个关键事实",
        "cdecl：参数右到左压栈，call 压返回地址",
        "局部变量用 [ebp-x] 寻址，ebp 是稳定坐标",
        "偏移 = ebp - buf + 4（本题 0x6c + 4 = 0x70）",
        "## 为什么需要 ROP",
        "NX 让栈/堆不可执行，shellcode 失效",
        "复用代码段中以 ret 结尾的 gadget 拼逻辑",
        "## 口诀",
        "写链按“被调用者视角”：[esp] 是返回地址",
    ], size=14)
    notes(s, "40 秒：先讲清楚偏移怎么来的——不是背 0x70，而是 ebp-buf+4；"
             "再讲 NX 逼出 ROP，以及写链时最容易错的“被调用者视角”。")

    # 4. plt/got
    s = blank(prs)
    header(s, "原理：PLT / GOT 与三类打法", "Dynamic linking")
    picture(s, FIG / "fig_pltgot.png", 0.5, 1.45, 7.4, 4.2)
    bullets(s, 8.2, 1.5, 4.6, 5.1, [
        "## 延迟绑定",
        "PLT stub → GOT → ld.so → 写回 GOT",
        "## 三种打法",
        "ret2libc1/2：直接用 system@plt",
        "ret2libc3：泄露 GOT 反推基址",
        "ret2dlresolve：伪造重定位让 ld.so 解析",
    ], size=14)
    notes(s, "40 秒：这张图是后面 5 道题共同的底层；强调 GOT 既是调用入口也是泄露源。")

    # 5. ret2text + shellcode
    s = blank(prs)
    header(s, "ret2text / ret2shellcode", "Basic ROP · 1")
    picture(s, FIG / "fig_chain_ret2text.png", 0.4, 1.5, 4.3, 3.6)
    picture(s, FIG / "fig_chain_ret2shellcode.png", 4.8, 1.5, 4.3, 3.6)
    bullets(s, 9.2, 1.6, 3.9, 4.6, [
        "## ret2text",
        "跳进 secure() 内 system(\"/bin/sh\") 调用点",
        "## ret2shellcode",
        "NX 关闭，strncpy 到可执行 .bss",
        "25 字节 shellcode 足够",
    ], size=13)
    text(s, 0.6, 5.6, 12, 0.9,
         "要点：ret2text 跳过 cmp/jne 校验；ret2shellcode 只需 0x64 字节内放下 shellcode，"
         "返回地址在被复制区域之外也能生效。", size=13, color=MUTED)
    notes(s, "30 秒：两题形成“有现成调用”和“无 NX”的对照。")

    # 6. ret2syscall
    s = blank(prs)
    header(s, "ret2syscall：没有 system 也能 execve", "Basic ROP · 2")
    picture(s, FIG / "fig_chain_ret2syscall.png", 0.5, 1.35, 5.6, 5.7)
    table(s, 6.5, 1.55, 6.2, 2.3, [
        ["作用", "地址"],
        ["pop eax; ret", "0x080bb196"],
        ["pop edx; pop ecx; pop ebx; ret", "0x0806eb90"],
        ["int 0x80", "0x08049421"],
        ["\"/bin/sh\"", "0x80be408"],
    ], [4.2, 2.0], size=12)
    bullets(s, 6.5, 4.1, 6.2, 2.4, [
        "静态链接、NX 开启、无 system",
        "eax=0xb，ebx=&str，ecx=edx=0",
        "pop 顺序与寄存器顺序相反，写链要倒着填",
    ], size=13)
    notes(s, "30 秒：寄存器赋值顺序是这题的考点；顺带说明静态链接 gadget 很丰富。")

    # 7. libc1/2
    s = blank(prs)
    header(s, "ret2libc1 / ret2libc2：拼出 system 的栈帧", "Basic ROP · 3")
    text(s, 0.6, 1.35, 12, 0.6,
         "[system@plt] [占位返回地址] [/bin/sh]        ← system 经 ret 进入时的视角",
         size=15, color=ORANGE, font=MONO)
    picture(s, FIG / "fig_chain_ret2libc1.png", 0.4, 2.0, 4.4, 4.0)
    picture(s, FIG / "fig_chain_ret2libc2.png", 4.9, 2.0, 4.4, 4.0)
    bullets(s, 9.5, 2.1, 3.6, 3.8, [
        "## libc1",
        "system@plt + rodata 的 /bin/sh",
        "## libc2",
        "用 gets 把 /bin/sh 写进 .bss",
        "链：[gets][system][buf2][buf2]",
    ], size=12)
    text(s, 0.6, 6.2, 12, 0.6,
         "踩坑：首版把参数放在 [esp]，被仿真器报“写只读页”——gets 把 0x08048490 当成了写入目标。",
         size=12, color=MUTED)
    notes(s, "40 秒：重点讲被调用者视角这个坑；这也是报告排错专章的案例一。")

    # 8. libc3
    s = blank(prs)
    header(s, "ret2libc3：泄露 → 计算 → 二次溢出", "Basic ROP · 4")
    bullets(s, 0.6, 1.5, 6.4, 5.2, [
        "## 第一轮",
        "puts(__libc_start_main@got) 泄露运行地址",
        "返回 main，准备第二轮",
        "## 计算",
        "base = leak - 0x18540（2.23）",
        "system = base + 0x3ada0",
        "## 第二轮",
        "system(\"/bin/sh\")",
        "偏移从 0x70 变成 0x68（main 被二次进入）",
        "## 为什么泄 __libc_start_main",
        "启动即解析，不依赖懒绑定顺序",
    ], size=14)
    picture(s, SCREENS / "ret2libc3.png", 7.2, 1.5, 5.6, 4.4)
    notes(s, "40 秒：讲清楚“为什么泄 __libc_start_main 而不是 puts”，以及 0x68 的排错过程。")

    # 9. dlresolve
    s = blank(prs)
    header(s, "ret2dlresolve：让动态链接器替我解析 system", "Advanced ROP")
    picture(s, FIG / "fig_dlresolve.png", 0.4, 1.35, 6.6, 4.3)
    bullets(s, 7.3, 1.5, 5.6, 5.2, [
        "## 思路",
        "Partial RELRO 下 .got.plt 可写",
        "伪造 Elf32_Rel + Elf32_Sym + \"system\"",
        "PLT0 + reloc_offset 触发解析",
        "## 两个只有读 ld.so 才知道的坑",
        "i386 推字节偏移，不是下标",
        "_dl_fixup 会查 DT_VERSYM → 选 sym_index 使版本槽为 0",
        "## 两种实现",
        "pwntools / 纯手工，均通过",
    ], size=13)
    notes(s, "50 秒：这是本次的加分点；突出两个坑，说明不是“调库了事”。")

    # 10. engineering
    s = blank(prs)
    header(s, "工程化：让“能跑一次”变成“谁都能跑”", "Engineering")
    bullets(s, 0.6, 1.5, 6.6, 4.8, [
        "## 唯一常量源 + 运行时断言",
        "targets.py 集中地址；NX/PIE/Canary/PLT 不符立即报错",
        "## 完整性",
        "bin/SHA256SUMS 校验每个目标",
        "## 双环境",
        "Qiling 仿真（无 Linux） + Docker/VM 原生",
        "## 可追溯",
        "analysis/、transcripts/、截图、报告逐项对应",
    ], size=14)
    picture(s, SCREENS / "ret2text.png", 7.3, 1.55, 5.4, 4.2)
    text(s, 0.6, 6.35, 12, 0.5,
         "CI：GitHub Actions 在 push 时跑 compileall + run_all.py(8 项) + ret2csu/SROP + libc 实验",
         size=12, color=MUTED)
    notes(s, "30 秒：工程化不是花架子——它保证报告里的每个数字都能复现。")

    # 11. troubleshooting
    s = blank(prs)
    header(s, "排错方法论：把“玄学失败”变成可验证假设", "Debugging")
    rows = [["候选 libc", "__libc_start_main", "推导基址", "页对齐"]]
    for version, info in sorted(db.items()):
        if "amd64" in version:
            continue
        base = 0x9001B540 - info["__libc_start_main"]
        rows.append([version, f"0x{info['__libc_start_main']:x}", f"0x{base:x}",
                     "是" if base % 0x1000 == 0 else "否"])
    table(s, 0.6, 1.55, 5.9, 2.2, rows, [1.7, 2.2, 1.4, 0.8], size=11)
    bullets(s, 6.9, 1.55, 5.9, 4.9, [
        "## libc 匹配",
        "ASLR 只随机基址，页内偏移固定",
        "leak - offset 必须页对齐 → 唯一候选",
        "错误版本：invalid instruction / 未映射读",
        "## 排错顺序",
        "偏移 → 目标地址 → 参数位置 → libc 版本",
        "每步都打印 ebp/buf/寄存器，不靠猜",
    ], size=13)
    text(s, 0.6, 6.2, 12, 0.5,
         "三个真实案例：ret2libc2 参数位置、ret2libc3 偏移漂移、ret2dlresolve 字节偏移/versym",
         size=12, color=MUTED)
    notes(s, "40 秒：这张表是“为什么不能猜 libc”的实证；也是报告第六章的精华。")

    # 12. closing
    s = blank(prs)
    text(s, 0.9, 2.0, 11.5, 1.0, "结论与收获", size=40, bold=True)
    bullets(s, 0.9, 3.2, 11.5, 3.0, [
        "完成 6 + 1（两种实现）+ 64 位 ret2csu + 32 位 SROP，10/10 自动化验证通过",
        "从“会调 pwntools”走到“读得懂 ld.so 的 _dl_fixup”",
        "把踩坑、排错、libc 匹配做成可复用的方法论",
        "双环境 + CI + 校验和，保证结果可复现",
    ], size=17)
    text(s, 0.9, 6.3, 11, 0.4, "谢谢，欢迎提问", size=18, color=ACCENT)
    notes(s, "20 秒收尾：强调可复现和方法论，而不是堆题量。")

    return prs


def main() -> int:
    prs = build()
    prs.save(OUT)
    print(f"[=] wrote {OUT} ({OUT.stat().st_size} bytes, {len(prs.slides)} slides)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
