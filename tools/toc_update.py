#!/usr/bin/env python3
"""Two-pass table of contents: find the page of every heading in report.pdf
and store it in docs/toc_pages.json so build_report.py can print page numbers.

Run after the first build_report.py + export_pdf.py, then rebuild both.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import fitz

LAB_ROOT = Path(__file__).absolute().parents[1]
PDF = LAB_ROOT / "docs" / "report.pdf"
OUT = LAB_ROOT / "docs" / "toc_pages.json"

sys.path.insert(0, str(LAB_ROOT / "tools"))
from build_report import TOC_ITEMS  # noqa: E402


def norm(s: str) -> str:
    return re.sub(r"\s+", "", s)


def main() -> int:
    if not PDF.is_file():
        print("[!] build the pdf first")
        return 1
    doc = fitz.open(PDF)
    pages = [norm(doc[i].get_text()) for i in range(doc.page_count)]
    mapping = {}
    start = 3  # skip cover/abstract/old toc
    for text, level in TOC_ITEMS:
        key = norm(text)
        for i in range(start, len(pages)):
            if key and key in pages[i]:
                mapping[text] = i + 1
                break
    OUT.write_text(json.dumps(mapping, ensure_ascii=False, indent=2), encoding="utf-8")
    missing = [t for t, _ in TOC_ITEMS if t not in mapping]
    print(f"[=] {len(mapping)}/{len(TOC_ITEMS)} headings located -> {OUT.name}")
    if missing:
        print("[!] not found:", missing)
    return 0


if __name__ == "__main__":
    sys.exit(main())
