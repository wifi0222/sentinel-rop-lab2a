#!/usr/bin/env python3
"""Produce the machine-readable analysis used by the report.

Outputs
-------
* ``bin/SHA256SUMS`` -- integrity manifest of every shipped target
* ``evidence/analysis/summary.json`` -- protections, PLT/GOT, gadgets, offsets
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

LAB_ROOT = Path(__file__).absolute().parents[1]
sys.path.insert(0, str(LAB_ROOT / "tools"))

import elfkit  # noqa: E402
import lab2_data  # noqa: E402

BIN = LAB_ROOT / "bin"

FILES = {
    "ret2text": BIN / "ret2text",
    "ret2shellcode": BIN / "ret2shellcode",
    "ret2syscall": BIN / "ret2syscall",
    "ret2libc1": BIN / "ret2libc1",
    "ret2libc2": BIN / "ret2libc2",
    "ret2libc3": BIN / "ret2libc3",
    "ret2dlresolve": BIN / "advanced" / "main_partial_relro_32",
    "libc.so.6": BIN / "libc.so.6",
    "ld-linux.so.2": BIN / "ld-linux.so.2",
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    sums = []
    summary = {"targets": {}, "libc": {}, "data": lab2_data.TARGETS}
    for name, path in FILES.items():
        if not path.is_file():
            print(f"[!] missing {path}")
            continue
        digest = sha256(path)
        sums.append(f"{digest}  {path.relative_to(LAB_ROOT).as_posix()}")
        if name in ("libc.so.6", "ld-linux.so.2"):
            continue
        info = elfkit.load(str(path))
        gadgets = elfkit.find_gadgets(info)
        wanted = {}
        for key in ("pop eax; ret", "pop ebx; ret", "pop ecx; ret", "pop edx; ret",
                    "pop edx; pop ecx; pop ebx; ret", "pop ebx; pop ebp; ret",
                    "int 0x80"):
            if key in gadgets:
                wanted[key] = gadgets[key]
        summary["targets"][name] = {
            "file": str(path.relative_to(LAB_ROOT)),
            "sha256": digest,
            "machine": info.machine,
            "type": info.etype,
            "static": info.static,
            "nx": info.nx,
            "pie": info.pie,
            "canary": info.canary,
            "relro": info.relro,
            "entry": info.entry,
            "bin_sh": info.bin_sh,
            "plt": info.plt,
            "got": info.got,
            "gadgets": wanted,
        }
    libc = elfkit.load(str(FILES["libc.so.6"]))
    for sym in ("system", "__libc_start_main", "puts", "read", "execve"):
        summary["libc"][sym] = libc.symbols.get(sym)
    idx = FILES["libc.so.6"].read_bytes().find(b"/bin/sh\x00")
    summary["libc"]["bin_sh"] = idx

    (BIN / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
    dest = LAB_ROOT / "evidence" / "analysis" / "summary.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[=] wrote {dest}")
    print(f"[=] wrote {BIN / 'SHA256SUMS'}")
    for name, t in summary["targets"].items():
        print(f"    {name:14s} NX={t['nx']} PIE={t['pie']} canary={t['canary']} "
              f"relro={t['relro']} static={t['static']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
