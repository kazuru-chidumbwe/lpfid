#!/usr/bin/env python3
"""For each module-nop / reference-jmp site with no jump-table entry in the module, name the reference entry's key.
usage: s47_jlkey.py <score_dir> <jl-rhel10.jsonl>"""
import glob, json, os, sys, collections
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

def keys(path):
    e = ELFFile(open(path, "rb")); secs = list(e.iter_sections())
    syms = list(e.get_section_by_name(".symtab").iter_symbols())
    fn = collections.defaultdict(list)
    for s in syms:
        if s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int): fn[s["st_shndx"]].append(s)
    ent = collections.defaultdict(dict)
    for rs in secs:
        if isinstance(rs, RelocationSection) and secs[rs["sh_info"]].name == "__jump_table":
            for r in rs.iter_relocations():
                ent[r["r_offset"] // 16][r["r_offset"] % 16] = (syms[r["r_info_sym"]], r["r_addend"])
    out = {}
    for e_ in ent.values():
        if 0 not in e_ or 8 not in e_: continue
        s, a = e_[0]; off = s["st_value"] + a
        for f in fn.get(s["st_shndx"], []):
            if f["st_value"] <= off < f["st_value"] + f["st_size"]:
                out[(f.name, off - f["st_value"])] = e_[8][0].name
    return out

score, jl = sys.argv[1:]
c = collections.Counter(); cache = {}
for r in map(json.loads, open(jl)):
    if r["jl_module"]: continue
    d = os.path.join(score, r["release"])
    if d not in cache:
        k = {}
        for o in glob.glob(os.path.join(d, "ref", "**", "*.o"), recursive=True): k.update(keys(o))
        cache[d] = k
    key = cache[d].get((r["function"], int(r["off"], 16)), "?")
    c[("tracepoint" if key.startswith("__tracepoint_") else key, r["function"])] += 1
for k, v in sorted(c.items()): print(v, *k)
