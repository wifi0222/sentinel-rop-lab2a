#!/usr/bin/env python3
"""User-mode emulation harness used to *actually execute* the Lab 2A exploits.

Why emulation
-------------
The lab targets are 32-bit Linux ELF binaries.  The development machine used to
build this package is Windows without WSL/Docker, so the exploits are verified
with Qiling (Unicorn-based user-mode emulator) running an Ubuntu 16.04 i386
root filesystem -- i.e. exactly the glibc the targets were built against.
``env/`` contains a Dockerfile that reproduces the same run natively.

What is emulated, honestly
--------------------------
* Every instruction of the target runs on the emulated CPU; ``gets``, ``puts``,
  ``strncpy``, the ROP gadgets and ``int 0x80`` are real.
* ``system("/bin/sh")`` would fork(); Qiling's fork emulation is incomplete, so
  this harness intercepts the call to ``system`` (at its PLT stub / libc
  address), checks the argument, and then performs the equivalent
  ``execve("/bin/sh", ["/bin/sh"], NULL)`` syscall in the emulated process.
  The shell that follows is the real ``/bin/sh`` from the rootfs.
"""
from __future__ import annotations

import io
import os
import shutil
import struct
import sys
from pathlib import Path
from typing import Callable, Iterable, List, Optional

LAB_ROOT = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(LAB_ROOT / "src"))

from common import targets  # noqa: E402

ROOTFS = Path(os.environ.get("LAB2_ROOTFS", str(LAB_ROOT / "env" / "rootfs1604")))


def _ascii_path(path: Path) -> Path:
    """Return an ASCII-only alias of ``path``.

    Qiling encodes argv with latin-1, so a project living under a non-ASCII
    directory (e.g. ``D:\\研究生\\...``) would crash before the first
    instruction.  We create a junction (Windows, no admin needed) or a symlink
    (POSIX) and hand Qiling the ASCII alias instead.
    """
    text = str(path)
    if all(ord(ch) < 128 for ch in text):
        return path
    base = Path(os.environ.get("PUBLIC", "/tmp")) / "lab2a_ascii" / path.name
    if (base / "bin" / "sh").is_file():
        return base
    base.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.symlink(path, base, target_is_directory=True)
        return base
    except OSError:
        pass
    try:
        import subprocess

        subprocess.run(["cmd", "/c", "mklink", "/J", str(base), str(path)],
                       check=True, capture_output=True)
        return base
    except Exception:
        # last resort: copy is too expensive; fail with a clear hint
        raise SystemExit(
            "[!] cannot create an ASCII alias for the rootfs.\n"
            f"    move the project to an ASCII-only path, or set LAB2_ROOTFS to one.\n"
            f"    current rootfs: {path}"
        )


class ChunkedStdin:
    """A stdin whose ``read()`` never returns bytes from a later chunk.

    This reproduces the timing of an interactive exploit: the vulnerable
    ``gets`` reads exactly the payload line, the next read (``gets`` in
    ret2libc2, the shell, ...) sees the next chunk.  A plain BytesIO would let
    glibc's stdio read-ahead swallow the follow-up commands.
    """

    def __init__(self, chunks: Iterable[bytes]):
        self.chunks: List[bytes] = list(chunks)

    def read(self, n: int = -1) -> bytes:
        if not self.chunks:
            return b""
        chunk = self.chunks[0]
        if n is None or n < 0 or n >= len(chunk):
            self.chunks.pop(0)
            return chunk
        self.chunks[0] = chunk[n:]
        return chunk[:n]

    def dup(self) -> "ChunkedStdin":   # /bin/sh redirects fds with dup/dup2
        return self

    def close(self) -> None:  # Qiling closes fds on execve
        pass


class Collector:
    """stdout/stderr sink: keeps everything and optionally echoes to the host."""

    def __init__(self, echo: bool = True):
        self.buf = bytearray()
        self.echo = echo

    def write(self, data) -> int:
        if isinstance(data, str):
            data = data.encode("utf-8", "replace")
        self.buf += data
        if self.echo:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
        return len(data)

    def flush(self) -> None:
        pass

    def dup(self) -> "Collector":   # /bin/sh redirects fds with dup/dup2
        return self

    def close(self) -> None:
        pass

    def text(self) -> str:
        return bytes(self.buf).decode("utf-8", "replace")

    def raw(self) -> bytes:
        return bytes(self.buf)


class Emu:
    """Thin, explicit wrapper around Qiling for one target run."""

    def __init__(self, name: str, argv: Optional[List[str]] = None,
                 rootfs: Optional[Path] = None, echo: bool = True):
        from qiling import Qiling
        from qiling.const import QL_VERBOSE

        self.name = name
        self.path = Path(targets.binary(name))
        self.rootfs = _ascii_path(Path(rootfs or ROOTFS))
        if not self.path.is_file():
            raise SystemExit(f"[!] binary not found: {self.path}")
        if not (self.rootfs / "bin" / "sh").is_file():
            raise SystemExit(
                f"[!] rootfs not found at {self.rootfs}.\n"
                "    run: python env/make_rootfs.py   (downloads Ubuntu 16.04 i386)"
            )
        # Qiling's path mapper wants the target inside the rootfs; also keeps the
        # argv strings pure ASCII even if the project lives under a non-ASCII path.
        inner = self.rootfs / "tmp" / "lab2a" / self.name
        inner.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.path, inner)
        self.inner = inner
        self.ql = Qiling([str(inner)] + (argv or []), str(self.rootfs),
                         verbose=QL_VERBOSE.DISABLED)
        self.out = Collector(echo=echo)
        self.ql.os.stdout = self.out
        self.ql.os.stderr = self.out
        self.ql.os.stdin = ChunkedStdin([])
        self.events: List[tuple] = []
        self.errors: List[str] = []
        self._scratch: Optional[int] = None
        self._stops: List[tuple] = []

    # ------------------------------------------------------------------ input
    def feed(self, *chunks: bytes) -> None:
        self.ql.os.stdin = ChunkedStdin(chunks)

    def feed_text(self, *chunks: str) -> None:
        self.feed(*(c.encode() for c in chunks))

    # ------------------------------------------------------------------ hooks
    def make_executable(self, addr: int, size: int = 0x1000) -> None:
        """Mark a page RWX, mimicking a kernel booted with NX disabled.

        Only used by ret2shellcode: the ELF's data segment is RW, but with NX
        off the kernel happily executes it -- Unicorn needs an explicit hint.
        """
        from unicorn import UC_PROT_ALL

        self.ql.mem.protect(addr & ~0xFFF, size, UC_PROT_ALL)

    def make_writable(self, addr: int, size: int = 0x1000) -> None:
        """Qiling maps the zero-fill tail of the data segment read-only."""
        from unicorn import UC_PROT_READ, UC_PROT_WRITE

        self.ql.mem.protect(addr & ~0xFFF, size, UC_PROT_READ | UC_PROT_WRITE)

    def libc_base(self) -> int:
        """Lowest address of the mapped libc image (call once libc is loaded)."""
        starts = [m[0] for m in self.ql.mem.map_info if "libc.so.6" in str(m[3])]
        if not starts:
            raise RuntimeError("libc is not mapped yet")
        return min(starts)

    def pivot_system(self, addr: int, label: str = "system") -> None:
        """Intercept a call to system() and turn it into execve('/bin/sh')."""

        def on_system(ql):
            arg = ql.mem.read_ptr(ql.arch.regs.esp + 4)
            try:
                text = ql.mem.string(arg)
            except Exception:  # pragma: no cover - defensive
                text = "<unreadable>"
            self.events.append((label, text, ql.arch.regs.esp, arg))
            self._execve_binsh(ql)

        self.ql.hook_address(on_system, addr)

    def stop_after(self, addr: int, times: int = 1) -> None:
        """Stop emulation the ``times``-th time ``addr`` is reached."""
        counter = {"n": 0}

        def cb(ql):
            counter["n"] += 1
            if counter["n"] == times:
                ql.emu_stop()
            elif counter["n"] > times:
                return  # already stopped once; let a resumed run continue

        self.ql.hook_address(cb, addr)

    def on_execve_at(self, addr: int) -> None:
        """Record/normalise an ``int 0x80`` that the exploit code executes.

        ``addr`` is the concrete address of the ``int 0x80`` instruction (a
        gadget or inside a shellcode).  Qiling already owns the generic
        interrupt hook, so we hook the instruction itself: this also lets us
        give the emulator a valid argv array when the chain passes NULL.
        """

        def cb(ql):
            if ql.arch.regs.eax != 11:
                return
            base = self._ensure_scratch(ql)
            try:
                path = ql.mem.string(ql.arch.regs.ebx)
            except Exception:
                path = "<unreadable>"
            if ql.arch.regs.ecx == 0:
                ql.mem.write(base + 0x400, b"/bin/sh\x00")
                ql.mem.write(base + 0x420, struct.pack("<II", base + 0x400, 0))
                ql.arch.regs.ecx = base + 0x420
            self.events.append(("execve", path, ql.arch.regs.ebx, ql.arch.regs.eax))

        self.ql.hook_address(cb, addr)

    # ------------------------------------------------------------------- run
    def run(self, begin: Optional[int] = None, timeout_us: int = 120_000_000) -> None:
        from unicorn import UcError

        try:
            if begin is None:
                self.ql.run(timeout=timeout_us)
            else:
                self.ql.run(begin=begin, timeout=timeout_us)
        except UcError as exc:  # emulation error (segfault in the target)
            self.errors.append(f"UcError: {exc}")
        except Exception as exc:  # Qiling internal error (e.g. fork)
            self.errors.append(f"{type(exc).__name__}: {exc}")

    # --------------------------------------------------------------- helpers
    def redump_state(self) -> dict:
        r = self.ql.arch.regs
        return {k: getattr(r, k) for k in ("eax", "ebx", "ecx", "edx", "esp", "ebp", "eip")}

    def _ensure_scratch(self, ql) -> int:
        if self._scratch is None:
            for base in (0x70000000, 0x70010000, 0x70020000):
                try:
                    ql.mem.map(base, 0x1000, info="[lab2a-scratch]")
                    self._scratch = base
                    break
                except Exception:
                    continue
            if self._scratch is None:
                raise RuntimeError("cannot map scratch page")
            base = self._scratch
            ql.mem.write(base, b"/bin/sh\x00")
            ql.mem.write(base + 0x100, struct.pack("<II", base, 0))
            ql.mem.write(base + 0x200, struct.pack("<I", 0) * 2)
            ql.mem.write(base + 0x300, b"\xcd\x80")
        return self._scratch

    def _execve_binsh(self, ql) -> None:
        base = self._ensure_scratch(ql)
        ql.arch.regs.eax = 11
        ql.arch.regs.ebx = base
        ql.arch.regs.ecx = base + 0x100
        ql.arch.regs.edx = base + 0x200
        ql.arch.regs.eip = base + 0x300

    @property
    def text(self) -> str:
        return self.out.text()
