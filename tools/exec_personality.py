#!/usr/bin/env python3
"""Exec a target with READ_IMPLIES_EXEC personality.

A 32-bit executable that requests an executable stack (PT_GNU_STACK RWX) relies
on the kernel's ``READ_IMPLIES_EXEC`` personality to make every readable mapping
executable -- that is what makes the classic ret2shellcode (jump to ``.bss``)
work on a native 32-bit kernel.  On x86-64 we normally start such binaries with
the bundled ``ld-linux.so.2``; the kernel then only sees the *loader's* ELF
(whose stack is not executable), so the personality is lost and ``.bss`` stays
non-executable.

This tiny launcher sets the personality and then execs the loader, restoring the
native semantics.  Usage:

    python3 tools/exec_personality.py <loader> <libdir> <binary>
"""
from __future__ import annotations

import ctypes
import os
import sys

READ_IMPLIES_EXEC = 0x0400000


def main() -> int:
    if len(sys.argv) < 4:
        print(__doc__, file=sys.stderr)
        return 2
    libc = ctypes.CDLL(None, use_errno=True)
    libc.personality(READ_IMPLIES_EXEC)
    loader, libdir, binary = sys.argv[1:4]
    os.execv(loader, [loader, "--library-path", libdir, binary] + sys.argv[4:])
    return 1


if __name__ == "__main__":
    sys.exit(main())
