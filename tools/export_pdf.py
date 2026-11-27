#!/usr/bin/env python3
"""Export docs/report.docx to docs/report.pdf with Microsoft Word (COM).

Word is only needed for the PDF copy; the .docx is the primary deliverable and
is accepted by the course.  On non-Windows hosts this script is a no-op.
"""
from __future__ import annotations

import sys
from pathlib import Path

LAB_ROOT = Path(__file__).absolute().parents[1]
DOCX = LAB_ROOT / "docs" / "report.docx"
PDF = LAB_ROOT / "docs" / "report.pdf"


def main() -> int:
    if not DOCX.is_file():
        print(f"[!] {DOCX} not found; run tools/build_report.py first")
        return 1
    try:
        import win32com.client as win32  # type: ignore
    except Exception:
        print("[!] pywin32 not available; keeping .docx only")
        return 0

    word = win32.DispatchEx("Word.Application")
    word.Visible = False
    try:
        doc = word.Documents.Open(str(DOCX), ReadOnly=False)
        # refresh fields (page numbers) before exporting
        try:
            doc.Fields.Update()
        except Exception:
            pass
        doc.SaveAs(str(PDF), FileFormat=17)   # 17 = wdFormatPDF
        doc.Close(False)
    finally:
        word.Quit()
    print(f"[=] wrote {PDF} ({PDF.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
