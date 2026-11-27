#!/usr/bin/env python3
"""Download a few i386 libc builds and record their symbol offsets.

Used by the "libc version matching" experiment in the report: a leaked address
only has its low 12 bits fixed by ASLR, so the correct libc can be identified by
checking which candidate makes ``leak - offset(symbol)`` page-aligned.

Outputs ``bin/libc_db.json`` and ``bin/libc_candidates/libc-<version>.so``.
"""
from __future__ import annotations

import io
import json
import lzma
import struct
import sys
import tarfile
import urllib.request
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

LAB_ROOT = Path(__file__).absolute().parents[1]
BIN = LAB_ROOT / "bin"
CAND = BIN / "libc_candidates"
POOL = "http://archive.ubuntu.com/ubuntu/pool/main/g/glibc/"

TARGETS = {
    "2.27": "libc6_2.27-3ubuntu1_i386.deb",
    "2.31": "libc6_2.31-0ubuntu9_i386.deb",
}


def download(name: str) -> bytes:
    cache = CAND / name
    if cache.is_file():
        return cache.read_bytes()
    print(f"[*] downloading {POOL + name}")
    req = urllib.request.Request(POOL + name, headers={"User-Agent": "Mozilla/5.0"})
    data = urllib.request.urlopen(req, timeout=180).read()
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_bytes(data)
    return data


def ar_member(blob: bytes, member: str) -> bytes:
    if not blob.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    off = 8
    while off + 60 <= len(blob):
        header = blob[off:off + 60]
        name = header[:16].decode().strip().rstrip("/")
        size = int(header[48:58].decode().strip())
        body = blob[off + 60:off + 60 + size]
        if name == member:
            return body
        off += 60 + size + (size % 2)
    raise KeyError(member)


def extract_libc(deb: bytes) -> bytes:
    data = ar_member(deb, "data.tar.xz")
    tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:xz")
    for m in tf.getmembers():
        if m.name.endswith("libc-2.27.so") or m.name.endswith("libc-2.31.so") or m.name.endswith("libc.so.6"):
            f = tf.extractfile(m)
            if f is not None:
                payload = f.read()
                if payload.startswith(b"\x7fELF") and len(payload) > 1_000_000:
                    return payload
    raise RuntimeError("libc not found in deb")


def offsets(blob: bytes) -> dict:
    with io.BytesIO(blob) as fh:
        elf = ELFFile(fh)
        syms = {}
        for sec in elf.iter_sections():
            if isinstance(sec, SymbolTableSection):
                for s in sec.iter_symbols():
                    if s.name and s["st_value"] and s.name not in syms:
                        syms[s.name] = s["st_value"]
    idx = blob.find(b"/bin/sh\x00")
    return {
        "system": syms["system"],
        "__libc_start_main": syms["__libc_start_main"],
        "bin_sh": idx,
    }


def main() -> int:
    CAND.mkdir(parents=True, exist_ok=True)
    db = {}
    base = BIN / "libc.so.6"
    db["2.23"] = {"file": "libc.so.6", **offsets(base.read_bytes())}
    for version, deb_name in TARGETS.items():
        deb = download(deb_name)
        blob = extract_libc(deb)
        local = CAND / f"libc-{version}.so"
        local.write_bytes(blob)
        db[version] = {"file": local.relative_to(LAB_ROOT).as_posix(), **offsets(blob)}
        print(f"[=] {version}: system={db[version]['system']:#x} "
              f"__libc_start_main={db[version]['__libc_start_main']:#x} "
              f"binsh={db[version]['bin_sh']:#x}")
    dest = BIN / "libc_db.json"
    dest.write_text(json.dumps(db, indent=2), encoding="utf-8")
    print(f"[=] wrote {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
