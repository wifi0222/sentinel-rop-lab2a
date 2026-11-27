#!/usr/bin/env python3
"""elfkit -- small static-analysis toolkit for the 32-bit ELF targets used in Lab 2A.

Features
--------
* checksec-style protection report (NX / PIE / RELRO / Canary)
* symbol table merge (dynsym + symtab)
* PLT stub -> symbol mapping (via .rel.plt / .rela.plt and the stub's `jmp [got]`)
* disassembly of a named function (or an address range)
* raw-byte gadget search (pop reg; ret, int 0x80, ...)
* string search (e.g. "/bin/sh")

Only depends on pyelftools + capstone.  Used by tools/analyze_all.py to produce
the machine-readable analysis that the exploit scripts and the report consume.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

POP_REG = {"eax": 0x58, "ecx": 0x59, "edx": 0x5A, "ebx": 0x5B, "esp": 0x5C,
           "ebp": 0x5D, "esi": 0x5E, "edi": 0x5F}


@dataclass
class ElfInfo:
    path: str
    bits: int = 0
    machine: str = ""
    etype: str = ""
    entry: int = 0
    nx: bool = True
    pie: bool = False
    relro: str = "No"
    canary: bool = False
    static: bool = False
    sections: Dict[str, Tuple[int, int]] = field(default_factory=dict)
    symbols: Dict[str, int] = field(default_factory=dict)
    plt: Dict[str, int] = field(default_factory=dict)       # symbol -> plt stub addr
    got: Dict[str, int] = field(default_factory=dict)       # symbol -> got slot addr
    bin_sh: List[int] = field(default_factory=list)
    _elf: Optional[ELFFile] = None

    def sec(self, name: str) -> Optional[Tuple[int, int]]:
        return self.sections.get(name)


def load(path: str) -> ElfInfo:
    f = open(path, "rb")
    elf = ELFFile(f)
    info = ElfInfo(path=path)
    info._elf = elf
    info.bits = elf.elfclass
    info.machine = {"EM_386": "i386", "EM_X86_64": "x86-64", "EM_ARM": "arm"}.get(
        str(elf["e_machine"]), str(elf["e_machine"]))
    info.etype = {2: "EXEC", 3: "DYN"}.get(elf["e_type"], str(elf["e_type"]))
    info.pie = info.etype == "DYN"
    info.entry = elf["e_entry"]
    info.static = elf.get_section_by_name(".dynamic") is None

    for name, sec in ((s.name, s) for s in elf.iter_sections()):
        if name and sec["sh_flags"]:
            info.sections[name] = (sec["sh_addr"], sec["sh_size"])

    # ---- symbols (both tables, dynsym first, symtab overrides) ----
    for sec in elf.iter_sections():
        if isinstance(sec, SymbolTableSection):
            for s in sec.iter_symbols():
                if s.name and s["st_value"]:
                    info.symbols[s.name] = s["st_value"]

    # ---- NX / RELRO / canary ----
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_GNU_STACK" and seg["p_flags"] & 1:
            info.nx = False
        if seg["p_type"] == "PT_GNU_RELRO":
            info.relro = "Partial"
    if not info.static and info.relro == "Partial":
        dyn = elf.get_section_by_name(".dynamic")
        if dyn is not None:
            for tag in dyn.iter_tags():
                if tag.entry.d_tag in ("DT_BIND_NOW",):
                    info.relro = "Full"
                if tag.entry.d_tag == "DT_FLAGS" and tag.entry.d_val & 8:
                    info.relro = "Full"
                if tag.entry.d_tag == "DT_FLAGS_1" and tag.entry.d_val & 1:
                    info.relro = "Full"
    if ".init_array" in info.sections:
        pass
    info.canary = "__stack_chk_fail" in info.symbols

    # ---- PLT map ----
    plt_sec = elf.get_section_by_name(".plt")
    if plt_sec is not None:
        plt_addr = plt_sec["sh_addr"]
        plt_data = plt_sec.data()
        stub_got: Dict[int, int] = {}
        # each x86 PLT stub is 16 bytes: ff 25 <got32> ...
        for off in range(0, len(plt_data), 16):
            chunk = plt_data[off:off + 16]
            if len(chunk) >= 6 and chunk[0] == 0xFF and chunk[1] == 0x25:
                got_addr = int.from_bytes(chunk[2:6], "little")
                stub_got[got_addr] = plt_addr + off
        for sec in elf.iter_sections():
            if not isinstance(sec, RelocationSection):
                continue
            if sec.name not in (".rel.plt", ".rela.plt"):
                continue
            symtab = elf.get_section(sec["sh_link"])
            if not isinstance(symtab, SymbolTableSection):
                continue
            for rel in sec.iter_relocations():
                sym_idx = rel["r_info_sym"] if "r_info_sym" in rel.entry else rel["r_info"] >> 8
                sym_name = symtab.get_symbol(sym_idx).name
                got_addr = rel["r_offset"]
                if sym_name:
                    info.got[sym_name] = got_addr
                    if got_addr in stub_got:
                        info.plt[sym_name] = stub_got[got_addr]
        # resolve lazy-binding GOT slots (.got.plt) for every plt symbol
        for sym, stub in list(info.plt.items()):
            info.got.setdefault(sym, stub + 2)

    # ---- /bin/sh occurrences ----
    data = f.read() if False else None
    with open(path, "rb") as raw:
        blob = raw.read()
    base = 0
    # map file offsets -> virtual addresses via PT_LOAD
    loads = []
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            loads.append((seg["p_offset"], seg["p_offset"] + seg["p_filesz"], seg["p_vaddr"]))
    start = 0
    while True:
        idx = blob.find(b"/bin/sh", start)
        if idx < 0:
            break
        va = None
        for off0, off1, vaddr in loads:
            if off0 <= idx < off1:
                va = vaddr + (idx - off0)
                break
        if va is not None:
            info.bin_sh.append(va)
        start = idx + 1
    return info


def disasm(info: ElfInfo, start: int, count: int = 60) -> List[str]:
    elf = info._elf
    text = elf.get_section_by_name(".text")
    if text is None:
        return []
    base, size = text["sh_addr"], text["sh_size"]
    data = text.data()
    off = start - base
    if off < 0 or off >= size:
        return []
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    out = []
    for insn in md.disasm(data[off:off + 512], start):
        out.append(f"{insn.address:#010x}: {insn.mnemonic:<8s} {insn.op_str}")
        if len(out) >= count:
            break
        if insn.mnemonic in ("ret", "retn") and insn.address > start:
            break
    return out


def find_gadgets(info: ElfInfo, max_depth: int = 4) -> Dict[str, int]:
    """Find simple `pop reg; [pop reg;]* ret` gadgets and `int 0x80`."""
    elf = info._elf
    text = elf.get_section_by_name(".text")
    base, data = text["sh_addr"], text.data()
    found: Dict[str, int] = {}
    regs = {v: k for k, v in POP_REG.items()}

    for i in range(len(data) - 8):
        # int 0x80
        if data[i] == 0xCD and data[i + 1] == 0x80:
            found.setdefault("int 0x80", base + i)
        # sequence of pops ending with ret
        if data[i] in regs:
            seq = []
            j = i
            while j < len(data) and data[j] in regs and len(seq) < max_depth:
                seq.append(regs[data[j]])
                j += 1
            if j < len(data) and data[j] == 0xC3 and seq:
                key = "pop " + "; pop ".join(seq) + "; ret"
                found.setdefault(key, base + i)
    return found


def checksec_text(info: ElfInfo) -> str:
    return (f"{info.machine} {info.etype} | NX={info.nx} PIE={info.pie} "
            f"RELRO={info.relro} Canary={info.canary} static={info.static}")


def main(argv: List[str]) -> int:
    path = argv[1]
    info = load(path)
    print(f"== {path} ==")
    print(checksec_text(info))
    print(f"entry={info.entry:#x} static={info.static}")
    if len(argv) > 2 and argv[2] == "--all":
        print("sections:", json.dumps({k: [hex(v[0]), hex(v[1])] for k, v in info.sections.items()}, indent=1))
        print("symbols:", json.dumps({k: hex(v) for k, v in sorted(info.symbols.items())}, indent=1))
        print("plt:", json.dumps({k: hex(v) for k, v in sorted(info.plt.items())}, indent=1))
        print("got:", json.dumps({k: hex(v) for k, v in sorted(info.got.items())}, indent=1))
        print("bin_sh:", [hex(x) for x in info.bin_sh])
        print("gadgets:")
        for k, v in sorted(find_gadgets(info).items(), key=lambda kv: kv[1]):
            print(f"  {v:#010x}  {k}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
