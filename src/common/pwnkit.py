"""Small pwntools wrapper shared by all exploit scripts.

Keeps every script's ``main()`` short and consistent: one place decides between
a local process (default) and a remote target (``--remote host:port``), sets the
arch/endianness, and optionally dumps the raw payload (used by the automated
verifier and by the demo recording).
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Optional

from pwn import ELF, context, log, process, remote


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Lab 2A exploit")
    p.add_argument("--remote", metavar="HOST:PORT", help="attack a remote target instead of a local process")
    p.add_argument("--payload-out", metavar="FILE", help="write the raw payload to FILE and exit")
    p.add_argument("--gdb", action="store_true", help="attach gdb to the local process (requires gdb)")
    p.add_argument("--quiet", action="store_true", help="only warnings and errors in the log")
    return p.parse_args(argv)


def prepare(binary: Path, args: argparse.Namespace, arch: str = "i386") -> ELF:
    """Set the pwntools context and return the parsed ELF."""
    context.clear(arch=arch, os="linux", endian="little")
    context.log_level = "warn" if args.quiet else "info"
    context.binary = elf = ELF(str(binary), checksec=False)
    return elf


def start(binary: Path, args: argparse.Namespace):
    """Return a tube: remote when --remote is given, local process otherwise."""
    if args.remote:
        host, _, port = args.remote.partition(":")
        log.info(f"connecting to {host}:{port}")
        return remote(host, int(port))
    log.info(f"spawning {binary}")
    argv = _argv(binary)
    if args.gdb:
        return process(argv, gdb=[])
    return process(argv)


def _elf_header(path: Path) -> tuple[int, bool]:
    """(bits, needs_loader) for an ELF file."""
    from elftools.elf.elffile import ELFFile

    with open(path, "rb") as f:
        bits = 64 if f.read(5)[4] == 2 else 32
    with open(path, "rb") as f:
        try:
            elf = ELFFile(f)
            dynamic = any(seg["p_type"] == "PT_INTERP" for seg in elf.iter_segments())
        except Exception:
            dynamic = True
    return bits, dynamic


def _argv(binary: Path) -> list[str]:
    """Command line for the target.

    On hosts whose glibc is not 2.23 (e.g. Ubuntu 22.04) set
    ``LAB2_LOADER`` / ``LAB2_LOADER64`` so the binaries run against the bundled
    loader+libc, exactly like the analysis environment.  Static binaries are
    executed directly, and ret2shellcode (which jumps into ``.bss``) is wrapped
    by ``tools/exec_personality.py`` to restore READ_IMPLIES_EXEC.
    """
    bits, dynamic = _elf_header(binary)
    if not dynamic:
        return [str(binary)]
    loader = os.environ.get("LAB2_LOADER64" if bits == 64 else "LAB2_LOADER")
    if not loader:
        return [str(binary)]
    libdir = os.environ.get(
        "LAB2_LIBDIR64" if bits == 64 else "LAB2_LIBDIR", str(binary.parent))
    if bits == 32 and binary.name == "ret2shellcode":
        launcher = Path(__file__).absolute().parents[2] / "tools" / "exec_personality.py"
        return [sys.executable, str(launcher), loader, libdir, str(binary)]
    return [loader, "--library-path", libdir, str(binary)]


def sendline(io, data: bytes) -> None:
    io.sendline(data)


def dump_payload(path: str, payload: bytes) -> None:
    Path(path).write_bytes(payload)
    log.success(f"payload ({len(payload)} bytes) written to {path}")
