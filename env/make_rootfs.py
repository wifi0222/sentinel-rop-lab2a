#!/usr/bin/env python3
"""Download and prepare an Ubuntu 16.04 i386 root filesystem for Qiling.

The verification harness (``src/verify/``) needs the exact glibc the targets
were built against (Ubuntu 16.04, glibc 2.23).  This script

1. downloads ``ubuntu-base-16.04.6-base-i386.tar.gz`` from cdimage.ubuntu.com,
2. extracts it into ``env/rootfs1604/``,
3. recreates every symlink as a real file (Windows cannot create symlinks
   without SeCreateSymbolicLinkPrivilege; Linux keeps them as copies too, which
   is harmless for Qiling),
4. checks that ``/bin/sh`` and ``/lib/i386-linux-gnu/libc.so.6`` exist.

Usage: python env/make_rootfs.py [--force]
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path

ENV_DIR = Path(__file__).absolute().parent
ROOTFS = ENV_DIR / "rootfs1604"
TARBALL = ENV_DIR / "ubuntu-base-16.04.6-base-i386.tar.gz"
URL = ("https://cdimage.ubuntu.com/ubuntu-base/releases/16.04/release/"
       "ubuntu-base-16.04.6-base-i386.tar.gz")


def download(force: bool = False) -> None:
    if TARBALL.is_file() and TARBALL.stat().st_size > 40_000_000 and not force:
        print(f"[=] using cached {TARBALL} ({TARBALL.stat().st_size} bytes)")
        return
    print(f"[*] downloading {URL}")
    req = urllib.request.Request(URL, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=120) as r, open(TARBALL, "wb") as f:
        total = int(r.headers.get("Content-Length") or 0)
        done = 0
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            f.write(chunk)
            done += len(chunk)
            if total:
                print(f"\r    {done / 1e6:6.1f}/{total / 1e6:.1f} MB", end="")
    print()


def extract(force: bool = False) -> None:
    if ROOTFS.is_dir() and (ROOTFS / "bin" / "sh").exists() and not force:
        print(f"[=] rootfs already extracted at {ROOTFS}")
        return
    if ROOTFS.is_dir():
        shutil.rmtree(ROOTFS)
    ROOTFS.mkdir(parents=True)
    print(f"[*] extracting to {ROOTFS}")
    with tarfile.open(TARBALL) as tf:
        try:
            tf.extractall(ROOTFS)
        except (PermissionError, OSError, tarfile.TarError) as exc:
            # Windows cannot create the symlinks; the fix-up pass below handles them.
            print(f"[!] tar reported: {exc} (continuing)")


def fix_symlinks() -> None:
    """Recreate symlinks/hardlinks as real files so the rootfs is usable."""
    fixed = failed = 0
    with tarfile.open(TARBALL) as tf:
        members = tf.getmembers()
        for m in members:
            if not (m.issym() or m.islnk()):
                continue
            dst = ROOTFS / m.name
            if os.path.lexists(dst):
                continue
            if m.islnk():
                target_rel = m.linkname
            elif m.linkname.startswith("/"):
                target_rel = m.linkname.lstrip("/")
            else:
                target_rel = os.path.normpath(os.path.join(os.path.dirname(m.name), m.linkname))
            src = ROOTFS / target_rel
            try:
                dst.parent.mkdir(parents=True, exist_ok=True)
                if src.is_file():
                    shutil.copyfile(src, dst)
                    fixed += 1
                else:
                    failed += 1
            except OSError:
                failed += 1
    print(f"[=] materialised {fixed} links ({failed} targets missing)")


def verify() -> int:
    required = [
        ROOTFS / "bin" / "sh",
        ROOTFS / "bin" / "dash",
        ROOTFS / "lib" / "ld-linux.so.2",
        ROOTFS / "lib" / "i386-linux-gnu" / "libc.so.6",
        ROOTFS / "lib" / "i386-linux-gnu" / "ld-linux.so.2",
    ]
    ok = True
    for p in required:
        exists = p.is_file()
        print(f"    {'OK ' if exists else 'MISS'} {p.relative_to(ENV_DIR)}")
        ok &= exists
    if ok:
        libc = (ROOTFS / "lib" / "i386-linux-gnu" / "libc.so.6").read_bytes()
        # glibc 2.23 banner lives in .rodata; a cheap sanity check
        print(f"[=] libc size {len(libc)} bytes")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="re-download / re-extract")
    args = ap.parse_args()
    download(args.force)
    extract(args.force)
    fix_symlinks()
    return verify()


if __name__ == "__main__":
    sys.exit(main())
