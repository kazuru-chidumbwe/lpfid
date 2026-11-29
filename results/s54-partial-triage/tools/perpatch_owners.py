#!/usr/bin/env python3
"""Per patch, the functions whose source lines it changes (true lines from truelines/<unit>.json, owners by DWARF
decl_line in the unit's P objects, __compiletime_assert excluded). Read-only.
usage (in the lab dir that holds out/ and truelines/): perpatch_owners.py UNIT [FUNCTION ...]"""
import json, os, sys
from elftools.elf.elffile import ELFFile

u, want = sys.argv[1], set(sys.argv[2:])


def decls(obj, src):
    d = {}
    e = ELFFile(open(obj, "rb"))
    dw = e.get_dwarf_info()
    for cu in dw.iter_CUs():
        lp = dw.line_program_for_CU(cu)
        files = {}
        if lp:
            for i, fe in enumerate(lp["file_entry"]):
                files[i if lp["version"] >= 5 else i + 1] = fe.name.decode()
        for die in cu.iter_DIEs():
            a = die.attributes
            if die.tag == "DW_TAG_subprogram" and "DW_AT_name" in a and "DW_AT_decl_line" in a and "DW_AT_decl_file" in a:
                nm = a["DW_AT_name"].value.decode()
                if os.path.basename(files.get(a["DW_AT_decl_file"].value, "")) == os.path.basename(src) \
                        and not nm.startswith("__compiletime_assert"):
                    d[nm] = a["DW_AT_decl_line"].value
    return sorted(d.items(), key=lambda kv: kv[1])


tl = json.load(open(f"truelines/{u}.json"))
for p, fs in sorted(tl.items()):
    for src, ls in sorted(fs.items()):
        obj = f"out/{u}/all/P/{src[:-2]}.o"
        if not os.path.exists(obj):
            print(f"{p}\t{src}\tno object"); continue
        order = decls(obj, src)
        own = {}
        for ln in ls:
            o = None
            for nm, dl in order:
                if dl <= ln:
                    o = nm
                else:
                    break
            own.setdefault(o or "GLOBAL", []).append(ln)
        sel = {k: v for k, v in own.items() if not want or k in want}
        if sel:
            print(f"{p}\t{src}\t" + "; ".join(f"{k}: {v}" for k, v in sorted(sel.items())))
