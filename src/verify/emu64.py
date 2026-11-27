#!/usr/bin/env python3
"""Minimal x86-64 user-mode harness for the ret2csu bonus exercise.

Same idea as ``emu.py`` but for the 64-bit System V ABI: a function reached
through ``ret`` sees ``[rsp]`` as its return address and its first argument in
``rdi``.  ``system()`` is intercepted at its real address, its ``rdi`` is
checked, and the equivalent ``execve("/bin/sh", ...)`` syscall is executed by
jumping to a ``syscall`` instruction inside the emulated libc.
"""
from __future__ import annotations

import os
import shutil
import struct
import sys
from pathlib import Path

LAB_ROOT = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(LAB_ROOT / "src"))

from common import targets  # noqa: E402
from verify.emu import ChunkedStdin, Collector, _ascii_path  # noqa: E402

ROOTFS = Path(os.environ.get(
    "LAB2_ROOTFS64", str(LAB_ROOT / "env" / "rootfs1604_amd64")))


class Emu64:
    def __init__(self, binary: Path, rootfs: Path | None = None, echo: bool = False):
        from qiling import Qiling
        from qiling.const import QL_VERBOSE

        self.path = Path(binary)
        self.rootfs = _ascii_path(Path(rootfs or ROOTFS))
        if not (self.rootfs / "bin" / "sh").is_file():
            raise SystemExit(f"[!] amd64 rootfs missing at {self.rootfs}; "
                             "run: python env/make_rootfs.py --arch amd64")
        inner = self.rootfs / "tmp" / "lab2a64" / self.path.name
        inner.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.path, inner)
        self.inner = inner
        self.ql = Qiling([str(inner)], str(self.rootfs), verbose=QL_VERBOSE.DISABLED)
        self.out = Collector(echo=echo)
        self.ql.os.stdout = self.out
        self.ql.os.stderr = self.out
        self.ql.os.stdin = ChunkedStdin([])
        self.events: list[tuple] = []
        self.errors: list[str] = []
        self._scratch = None

    # ---------------------------------------------------------------- helpers
    def feed(self, *chunks: bytes) -> None:
        self.ql.os.stdin = ChunkedStdin(chunks)

    def libc_base(self) -> int:
        starts = [m[0] for m in self.ql.mem.map_info if "libc.so.6" in str(m[3])]
        if not starts:
            raise RuntimeError("libc not mapped yet")
        return min(starts)

    def hook(self, addr: int, cb) -> None:
        self.ql.hook_address(cb, addr)

    def _scratch_page(self) -> int:
        if self._scratch is None:
            for base in (0x70000000, 0x70010000, 0x70020000, 0x70030000):
                try:
                    self.ql.mem.map(base, 0x1000, info="[lab2a64-scratch]")
                    self._scratch = base
                    break
                except Exception:
                    continue
            if self._scratch is None:
                raise RuntimeError("cannot map scratch page")
            b = self._scratch
            self.ql.mem.write(b, b"/bin/sh\x00")
            self.ql.mem.write(b + 0x100, struct.pack("<QQ", b, 0))
            self.ql.mem.write(b + 0x200, struct.pack("<Q", 0))
        return self._scratch

    def _syscall_gadget(self) -> int:
        import capstone
        from elftools.elf.elffile import ELFFile

        libc = self.rootfs / "lib" / "x86_64-linux-gnu" / "libc.so.6"
        with open(libc, "rb") as f:
            elf = ELFFile(f)
            text = elf.get_section_by_name(".text")
            data = text.data()
            idx = data.find(b"\x0f\x05")
            return self.libc_base() + text["sh_addr"] + idx

    # ------------------------------------------------------------------ hooks
    def pivot_system(self, addr: int) -> None:
        def cb(ql):
            arg = ql.arch.regs.rdi
            try:
                s = ql.mem.string(arg)
            except Exception:
                s = "<unreadable>"
            self.events.append(("system", s, arg))
            self._execve(ql)

        self.hook(addr, cb)

    def _execve(self, ql) -> None:
        b = self._scratch_page()
        ql.arch.regs.rax = 59          # __NR_execve
        ql.arch.regs.rdi = b
        ql.arch.regs.rsi = b + 0x100
        ql.arch.regs.rdx = b + 0x200
        ql.arch.regs.rip = self._syscall_gadget()

    # -------------------------------------------------------------------- run
    def run(self, timeout_us: int = 60_000_000) -> None:
        from unicorn import UcError

        try:
            self.ql.run(timeout=timeout_us)
        except UcError as exc:
            self.errors.append(f"UcError: {exc}")
        except Exception as exc:  # noqa: BLE001
            self.errors.append(f"{type(exc).__name__}: {exc}")

    @property
    def text(self) -> str:
        return self.out.text()
