#!/usr/bin/env python3
"""Download and prepare an Ubuntu 16.04 root filesystem for Qiling.

Two architectures are supported because the bonus material uses both:

* ``i386``  -- the six basic ROP targets and ret2dlresolve (glibc 2.23, 32-bit)
* ``amd64`` -- the 64-bit ret2cwu / ret2__libc_csu_init exercise (glibc 2.23)

The script downloads the matching ``ubuntu-base`` tarball, extracts it, recreates
every symlink as a real file (Windows cannot create symlinks without
SeCreateSymbolicLinkPrivilege; harmless on Linux) and verifies that the loader,
libc and /bin/sh are present.

Usage: python env/make_rootfs.py [--arch i386|amd64] [--force]
"""
from __future__ import annotations

import argparse
import os
import stat
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path

ENV_DIR = Path(__file__).absolute().parent

DISTS = {
    "i386": {
        "url": ("https://cdimage.ubuntu.com/ubuntu-base/releases/16.04/release/"
                "ubuntu-base-16.04.6-base-i386.tar.gz"),
        "dir": "rootfs1604",
        "libs": ["lib/ld-linux.so.2", "lib/i386-linux-gnu/libc.so.6",
                 "lib/i386-linux-gnu/ld-linux.so.2"],
        "size": 40_000_000,
    },
    "amd64": {
        "url": ("https://cdimage.ubuntu.com/ubuntu-base/releases/16.04/release/"
                "ubuntu-base-16.04.6-base-amd64.tar.gz"),
        "dir": "rootfs1604_amd64",
        "libs": ["lib64/ld-linux-x86-64.so.2", "lib/x86_64-linux-gnu/libc.so.6"],
        "size": 40_000_000,
    },
}


def download(url: str, dest: Path, min_size: int, force: bool) -> None:
    if dest.is_file() and dest.stat().st_size > min_size and not force:
        print(f"[=] using cached {dest} ({dest.stat().st_size} bytes)")
        return
    print(f"[*] downloading {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=180) as r, open(dest, "wb") as f:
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


def extract(tarball: Path, rootfs: Path, force: bool) -> None:
    if rootfs.is_dir() and (rootfs / "bin" / "sh").exists() and not force:
        print(f"[=] rootfs already extracted at {rootfs}")
        return
    if rootfs.is_dir():
        def _onerror(func, path, _exc):
            os.chmod(path, stat.S_IWRITE)
            func(path)
        shutil.rmtree(rootfs, onerror=_onerror)
    rootfs.mkdir(parents=True)
    print(f"[*] extracting to {rootfs}")
    # Extract regular files ourselves and let fix_symlinks() recreate links:
    # tarfile's own link handling recurses forever on cyclic symlinks (seen in
    # the Ubuntu base images) and needs symlink privileges on Windows.
    with tarfile.open(tarball) as tf:
        for m in tf:
            if m.issym() or m.islnk():
                continue
            dst = rootfs / m.name
            if m.isdir():
                dst.mkdir(parents=True, exist_ok=True)
                continue
            if not m.isfile():
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(m)
            if src is not None:
                dst.write_bytes(src.read())
                os.chmod(dst, stat.S_IWRITE | stat.S_IREAD)


def fix_symlinks(tarball: Path, rootfs: Path) -> None:
    fixed = failed = 0
    with tarfile.open(tarball) as tf:
        for m in tf.getmembers():
            if not (m.issym() or m.islnk()):
                continue
            dst = rootfs / m.name
            if os.path.lexists(dst):
                continue
            if m.islnk():
                target_rel = m.linkname
            elif m.linkname.startswith("/"):
                target_rel = m.linkname.lstrip("/")
            else:
                target_rel = os.path.normpath(os.path.join(os.path.dirname(m.name), m.linkname))
            src = rootfs / target_rel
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


def verify(rootfs: Path, libs: list[str]) -> int:
    required = [rootfs / "bin" / "sh", rootfs / "bin" / "dash"] + [rootfs / p for p in libs]
    ok = True
    for p in required:
        exists = p.is_file()
        print(f"    {'OK ' if exists else 'MISS'} {p.relative_to(rootfs.parent)}")
        ok &= exists
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", choices=sorted(DISTS), default="i386")
    ap.add_argument("--force", action="store_true", help="re-download / re-extract")
    args = ap.parse_args()
    cfg = DISTS[args.arch]
    tarball = ENV_DIR / Path(cfg["url"]).name
    rootfs = ENV_DIR / cfg["dir"]

    download(cfg["url"], tarball, cfg["size"], args.force)
    extract(tarball, rootfs, args.force)
    fix_symlinks(tarball, rootfs)
    return verify(rootfs, cfg["libs"])


if __name__ == "__main__":
    sys.exit(main())
