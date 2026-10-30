#!/usr/bin/env python3
"""S47 A1 string-offset test: every relocation of the module whose target lies in a read-only data section without
SHF_STRINGS (klp-build's merged `.rodata`) is resolved to its effective offset (absolute types: addend; PC-relative
types in executable sections: addend + 4, the bias when the field ends the instruction, which holds for RIP-relative lea/mov; PC-relative fields in data tables such as __bug_table: addend). The offset is
classed STRING_START (offset 0 or preceded by NUL, and the bytes from it are printable text up to a NUL), MID_STRING
(inside printable text that started earlier: the signature of the elf_add_data() fault of Section 7.3), or DATA
(anything else, inspected by hand). A symbol that starts exactly at the offset (for example a printk_index
entry) is reported as SYMBOL_START. usage: s47_strstart.py <module.ko>  -> JSON on stdout"""
import json, string, sys
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

PRINT = set(bytes(string.printable, "ascii")) | {1}   # 0x01 = KERN_SOH, the printk level prefix
PCREL = {2, 4, 9, 24, 26, 41, 42}   # PC32, PLT32, GOTPCREL, PC64, GOTPC32, GOTPCRELX, REX_GOTPCRELX
f = open(sys.argv[1], "rb")
e = ELFFile(f)
secs = list(e.iter_sections())
target_secs = {i for i, s in enumerate(secs) if s.name.startswith(".rodata") and not (s["sh_flags"] & 0x20)}
data = {i: secs[i].data() for i in target_secs}


def is_text(b):
    return len(b) > 0 and all(c in PRINT for c in b)


rows, counts = [], {"STRING_START": 0, "MID_STRING": 0, "SYMBOL_START": 0, "DATA": 0}
symtab0 = e.get_section_by_name(".symtab")
starts = {(s["st_shndx"], s["st_value"]) for s in symtab0.iter_symbols() if s["st_size"] and s.name}
for rs in secs:
    if not isinstance(rs, RelocationSection):
        continue
    symtab = e.get_section(rs["sh_link"])
    applied = e.get_section(rs["sh_info"])
    in_code = bool(applied["sh_flags"] & 0x4)
    for r in rs.iter_relocations():
        sym = symtab.get_symbol(r["r_info_sym"])
        sh = sym["st_shndx"]
        if not isinstance(sh, int) or sh not in target_secs:
            continue
        off = sym["st_value"] + r["r_addend"] + (4 if in_code and r["r_info_type"] in PCREL else 0)
        d = data[sh]
        if off < 0 or off >= len(d):
            cls, text = "DATA", None
        else:
            end = d.find(b"\0", off)
            start = d.rfind(b"\0", 0, off) + 1
            if start == off and end > off and is_text(d[off:end]):
                cls, text = "STRING_START", d[off:end].decode("ascii", "replace")
            elif start < off and end > off and is_text(d[start:end]):
                cls, text = "MID_STRING", d[start:end].decode("ascii", "replace")
            elif (sh, off) in starts:
                cls, text = "SYMBOL_START", None
            else:
                cls, text = "DATA", None
        counts[cls] += 1
        if cls != "STRING_START":
            rows.append({"reloc_sec": rs.name, "r_offset": r["r_offset"], "type": r["r_info_type"],
                         "target": secs[sh].name, "offset": off, "class": cls, "text": text})
print(json.dumps({"module": sys.argv[1].rsplit("/", 1)[-1], "counts": counts, "non_string_start": rows}, indent=1))
