#!/usr/bin/env python3
"""S47 A2 classification of every binding divergence (gate off) on an unmodified RHEL module.
For each divergent function, the relocations of module and reference are paired by their offset inside the function
(klp-build copies the function as compiled with the same flags, so the layouts match; a function whose relocation
offsets do not pair is classed UNPAIRED). Each relocation is resolved from its own bytes:
  - effective offset = addend + (instruction end - field) for PC-relative types in code, else addend
  - named symbol -> (name, effective offset); `.klp.sym.<obj>.<name>,<pos>` -> name
  - section symbol of a string section (SHF_STRINGS) or of klp-build's merged `.rodata` -> ("str", text at offset)
  - other section symbol -> (symbol covering the offset, offset inside it)
A pair is SAME, LINE_ONLY (strings equal except a decimal line number after ':', the `#line` renumbering of
klp-build's fix-patch-lines) or DIFFERENT. The function's class is the worst of its pairs. A different relocation
count or unpaired offsets give UNPAIRED. Anything other than SAME or LINE_ONLY is a candidate fault.
usage: s47_classify.py <release_dir>  -> JSON lines on stdout"""
import json, re, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

PCREL = {2, 4, 9, 24, 26, 41, 42}
LINE = re.compile(r":\d+")
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


class Obj:
    def __init__(self, path):
        self.e = ELFFile(open(path, "rb"))
        self.secs = list(self.e.iter_sections())
        self.st = self.e.get_section_by_name(".symtab")
        self.syms = list(self.st.iter_symbols())

    def func(self, name):
        for s in self.syms:
            if s.name == name and s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int):
                return s
        return None

    def covering(self, shndx, off):
        best = None
        for s in self.syms:
            if s["st_shndx"] == shndx and s.name and s["st_info"]["type"] in ("STT_OBJECT", "STT_FUNC"):
                if s["st_value"] <= off < s["st_value"] + max(s["st_size"], 1):
                    best = (s.name, off - s["st_value"])
        return best

    def relocs(self, fsym):
        sh = fsym["st_shndx"]
        base, size = fsym["st_value"], fsym["st_size"]
        code = self.secs[sh].data()
        insns = list(MD.disasm(code[base:base + size], base))
        out = {}
        for rs in self.secs:
            if not isinstance(rs, RelocationSection) or rs["sh_info"] != sh:
                continue
            for r in rs.iter_relocations():
                o = r["r_offset"]
                if not base <= o < base + size:
                    continue
                ins = next((i for i in insns if i.address <= o < i.address + i.size), None)
                bias = (ins.address + ins.size - o) if (ins and r["r_info_type"] in PCREL) else 0
                eff = r["r_addend"] + bias
                sym = self.syms[r["r_info_sym"]]
                if sym["st_info"]["type"] == "STT_SECTION":
                    tsec = self.secs[sym["st_shndx"]]
                    off = sym["st_value"] + eff
                    if tsec["sh_flags"] & 0x20 or tsec.name == ".rodata" and self.covering(sym["st_shndx"], off) is None:
                        d = tsec.data()
                        tgt = ("str", d[off:d.find(b"\0", off)].decode("latin1") if 0 <= off < len(d) else f"@{off}", 0)
                    else:
                        c = self.covering(sym["st_shndx"], off)
                        tgt = ("sym", c[0], c[1]) if c else ("sec", tsec.name, off)
                else:
                    n = sym.name
                    if n.startswith(".klp.sym."):
                        n = n.split(".", 3)[3].rsplit(",", 1)[0]
                    tgt = ("sym", n, eff)
                out[o - base] = (r["r_info_type"], tgt)
        return out


D = Path(sys.argv[1])
ko = next((D / "ko").glob("*.ko"))
refs = sorted((D / "ref").rglob("*.o"))
t1 = json.load(open(D / "t1off.json"))
M = Obj(ko)
for fdiv in t1["divergent_functions"]:
    fn = fdiv["function"]
    fm = M.func(fn)
    R = next((Obj(r) for r in refs if Obj(r).func(fn) is not None), None)
    fr = R.func(fn) if R else None
    rec = {"release": D.name, "function": fn}
    if fm is None or fr is None:
        rec.update(cls="UNPAIRED", why="function missing on one side")
        print(json.dumps(rec)); continue
    rm, rr = M.relocs(fm), R.relocs(fr)
    if set(rm) != set(rr):
        rec.update(cls="UNPAIRED", why=f"offsets differ: {len(rm)} vs {len(rr)}",
                   only_mod=sorted(set(rm) - set(rr))[:10], only_ref=sorted(set(rr) - set(rm))[:10])
        print(json.dumps(rec)); continue
    pairs, worst = [], "SAME"
    rank = {"SAME": 0, "LINE_ONLY": 1, "DIFFERENT": 2}
    for o in sorted(rm):
        (tm, am), (tr, ar) = rm[o], rr[o]
        if tm == tr and am == ar:
            continue
        if tm == tr and am[0] == ar[0] == "str" and LINE.sub(":N", am[1]) == LINE.sub(":N", ar[1]):
            c = "LINE_ONLY"
        else:
            c = "DIFFERENT"
        pairs.append({"off": o, "class": c, "module": [tm, *am], "reference": [tr, *ar]})
        worst = max(worst, c, key=rank.get)
    rec.update(cls=worst, relocs=len(rm), differing=pairs)
    print(json.dumps(rec))
