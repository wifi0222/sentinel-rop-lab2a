#!/usr/bin/env python3
"""Assemble the course submission package.

Produces::

    submission/王斐_<学号>_EX2A/
    ├── 王斐_<学号>_ex2A_src/          # src + bin + tools + env + Makefile
    ├── 王斐_<学号>_ex2A_report.pdf
    ├── 王斐_<学号>_ex2A_report.docx
    └── 王斐_<学号>_ex2A_play.mp4
    submission/王斐_<学号>_EX2A.zip     # plain ZIP, no password (course rule)

Usage:
    python tools/pack.py --student-id 202518008829001
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import zipfile
from pathlib import Path

LAB_ROOT = Path(__file__).absolute().parents[1]
SUB = LAB_ROOT / "submission"

SKIP_DIRS = {"__pycache__", "rootfs1604", "rootfs1604_amd64", ".git", "frames", "submission", ".idea", ".vscode"}
SKIP_SUFFIX = {".pyc", ".tar.gz"}


def load_student() -> dict:
    cfg = LAB_ROOT / "student.json"
    if cfg.is_file():
        return json.loads(cfg.read_text(encoding="utf-8"))
    return {"name": "王斐", "student_id": "2025XXXXXX", "git_url": ""}


def copy_tree(src: Path, dst: Path) -> None:
    for path in src.rglob("*"):
        rel = path.relative_to(src)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if path.is_dir():
            continue
        if path.suffix in SKIP_SUFFIX or path.name.endswith(".tar.gz"):
            continue
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)


def build(st: dict) -> Path:
    name, sid = st["name"], st["student_id"]
    base = f"{name}_{sid}_EX2A"
    folder = SUB / base
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)

    src_name = f"{name}_{sid}_ex2A_src"
    src_dir = folder / src_name
    src_dir.mkdir()

    for item in ("src", "bin", "tools", "env"):
        p = LAB_ROOT / item
        if p.is_dir():
            copy_tree(p, src_dir / item)
    for item in ("Makefile", ".gitignore", "student.example.json"):
        p = LAB_ROOT / item
        if p.is_file():
            shutil.copy2(p, src_dir / item)
    # supporting material belongs with the code as well
    (src_dir / "docs").mkdir(exist_ok=True)
    for extra in ("report.docx", "slides.pptx", "NATIVE_RECORD.md", "REAL_CAPTURE.md",
                  "SUBMIT.md", "narration.md", "play_native.mp4"):
        src = LAB_ROOT / "docs" / extra
        if src.is_file():
            shutil.copy2(src, src_dir / "docs" / extra)
    real_shots = LAB_ROOT / "evidence" / "screens" / "real"
    if real_shots.is_dir():
        copy_tree(real_shots, src_dir / "evidence" / "screens" / "real")
    native_cast = LAB_ROOT / "evidence" / "native" / "session-native.cast"
    if native_cast.is_file():
        shutil.copy2(native_cast, src_dir / "docs" / "session-native.cast")

    for suffix in ("pdf", "docx"):
        p = LAB_ROOT / "docs" / f"report.{suffix}"
        if p.is_file():
            shutil.copy2(p, folder / f"{base}_report.{suffix}")
    video = LAB_ROOT / "docs" / "play_real.mp4"
    if not video.is_file():
        video = LAB_ROOT / "docs" / "play.mp4"
    if video.is_file():
        shutil.copy2(video, folder / f"{base}_play.mp4")

    zip_path = SUB / f"{base}.zip"
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                zf.write(path, path.relative_to(SUB).as_posix())
    return zip_path


def inspect(zip_path: Path) -> None:
    with zipfile.ZipFile(zip_path) as zf:
        names = zf.namelist()
        total = sum(i.file_size for i in zf.infolist())
    print(f"[=] {zip_path.name}: {len(names)} entries, "
          f"{zip_path.stat().st_size / 1e6:.2f} MB compressed, "
          f"{total / 1e6:.2f} MB uncompressed")
    tops = sorted({n.split('/')[1] for n in names if n.count('/') >= 1})
    for t in tops[:12]:
        print(f"    {t}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--student", default=None)
    ap.add_argument("--student-id", default=None)
    args = ap.parse_args()
    st = load_student()
    if args.student:
        st["name"] = args.student
    if args.student_id:
        st["student_id"] = args.student_id
    if "X" in st["student_id"]:
        print("[!] student_id still looks like a placeholder; edit student.json first")
    video_ok = any((LAB_ROOT / v).is_file() for v in ("docs/play_real.mp4", "docs/play.mp4"))
    for needed in ("docs/report.pdf", "docs/report.docx"):
        if not (LAB_ROOT / needed).is_file():
            print(f"[!] missing {needed}; run make report first")
            return 1
    if not video_ok:
        print("[!] missing docs/play_real.mp4 or docs/play.mp4; record or render a video first")
        return 1
    zip_path = build(st)
    inspect(zip_path)
    print(f"[=] ready: {zip_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
