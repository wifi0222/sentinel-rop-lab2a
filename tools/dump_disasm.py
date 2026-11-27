#!/usr/bin/env python3
"""Dump function disassembly for the Lab 2A targets (helps pin stack offsets)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import elfkit  # noqa: E402

BIN = Path(__file__).resolve().parent.parent / "bin"
TARGETS = ["ret2text", "ret2shellcode", "ret2syscall", "ret2libc1", "ret2libc2", "ret2libc3"]


def main() -> int:
    out = []
    for name in TARGETS:
        path = BIN / name
        info = elfkit.load(str(path))
        out.append(f"===== {name} @ {path} =====")
        out.append(elfkit.checksec_text(info))
        for fn in ("main", "secure"):
            addr = info.symbols.get(fn)
            if not addr:
                continue
            out.append(f"--- {fn} @ {addr:#x} ---")
            out.extend(elfkit.disasm(info, addr, count=80))
        out.append("")
    text = "\n".join(out)
    dest = Path(__file__).resolve().parent.parent / "evidence" / "analysis" / "disasm.txt"
    dest.write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
