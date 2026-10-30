#!/usr/bin/env python3
"""S47 A4 follow-up: is every module-nop / reference-jmp difference of body_check a jump-label site?
For each such site (function, offset), look for a `__jump_table` entry whose code field (relocation at entry+0)
resolves to that instruction, in the module and in the reference. A jump-label site is patched by the kernel at run
time to nop or jmp from the key's state, so the two encodings are the same site.
usage: s47_jl.py <score_dir> <body-rhel10.jsonl>  -> one JSON line per site"""
import glob, json, os, sys
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection


def jl_sites(path):
    """{(function, offset)} of jump-label code fields in one object."""
    e = ELFFile(open(path, "rb"))
    secs = list(e.iter_sections())
    syms = list(e.get_section_by_name(".symtab").iter_symbols())
    funcs = {}
    for s in syms:
        if s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int):
            funcs.setdefault(s["st_shndx"], []).append(s)
    out = set()
    for rs in secs:
        if not isinstance(rs, RelocationSection) or secs[rs["sh_info"]].name != "__jump_table":
            continue
        for r in rs.iter_relocations():
            if r["r_offset"] % 16 != 0:          # entry: code, target (PC32 each), key (PC64)
                continue
            sym = syms[r["r_info_sym"]]
            sh = sym["st_shndx"]
            if not isinstance(sh, int):
                continue
            off = sym["st_value"] + r["r_addend"] + r["r_offset"] % 4 if False else sym["st_value"] + r["r_addend"]
            for f in funcs.get(sh, []):
                if f["st_value"] <= off < f["st_value"] + f["st_size"]:
                    out.add((f.name, off - f["st_value"]))
    return out


score, body = sys.argv[1:]
for line in open(body):
    r = json.loads(line)
    if not r["divergent"]:
        continue
    d = os.path.join(score, r["release"])
    mod = jl_sites(glob.glob(os.path.join(d, "ko", "*.ko"))[0])
    ref = set()
    for o in glob.glob(os.path.join(d, "ref", "**", "*.o"), recursive=True):
        ref |= jl_sites(o)
    for f in r["divergent"]:
        for s in f["first"]:
            m = s.split(" | ")[0].split()
            off = int(m[1], 16)
            k = (f["function"], off)
            print(json.dumps({"release": r["release"], "function": f["function"], "off": hex(off),
                              "pair": s, "jl_module": k in mod, "jl_reference": k in ref}))
