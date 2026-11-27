import sys
from pathlib import Path

LAB = Path(r"C:\lab2a")
sys.path.insert(0, str(LAB / "src")); sys.path.insert(0, str(LAB / "src" / "advanced"))

from pwn import ELF, context
context.log_level = "error"

import ret2dlresolve_manual as m
from verify.emu import Emu

elf = ELF(str(m.BIN), checksec=False)
payload = m.build_payload(elf)
emu = Emu("ret2dlresolve", echo=False)
emu.make_writable(0x804A000, 0x2000)

calls = []


def at_strcmp(ql):
    esp = ql.arch.regs.esp
    a = ql.mem.read_ptr(esp + 4)
    b = ql.mem.read_ptr(esp + 8)

    def s(x):
        try:
            return ql.mem.string(x)[:40]
        except Exception as exc:
            return "BAD<%s>" % exc

    calls.append((a, s(a), b, s(b)))


emu.ql.hook_address(at_strcmp, 0x47D2FB0)
emu.feed(payload + b"\n", b"echo PWNED; exit\n")
emu.run()
for i, (a, sa, b, sb) in enumerate(calls[-6:], 1):
    print(i, hex(a), repr(sa), "vs", hex(b), repr(sb))
print("total", len(calls), "errors:", emu.errors)
