#!/usr/bin/env python3
"""S49 addendum m: enumerate sites for the `stalebind` operator.

A site is a relocation in an ordinary (non-livepatch) relocation section of an unmodified module such that
  - the relocated place lies in a function the module replaces (in F_M, read by the frozen module_funcs),
  - the target symbol is a sized function the module itself defines and does not replace,
  - the target's name is defined exactly once as a function in the pin's vmlinux (so position 0 is valid and the
    mutant binds an existing kernel copy, the form of the openEuler AArch64 fault; a function the fix adds has no
    kernel copy and is not a site).

Usage: stalebind_sites.py <vmlinux> <ko> [<ko> ...]   -> one JSON line per module
"""
import bisect, hashlib, json, subprocess, sys
sys.path.insert(0, "/home/test/s49/bin")
import scope_diff_s49 as sd
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection


def vmlinux_funcs(vmlinux):
    out = {}
    for line in subprocess.run(["nm", vmlinux], capture_output=True, text=True).stdout.splitlines():
        p = line.split()
        if len(p) == 3 and p[1] in "tTwW":
            out[p[2]] = out.get(p[2], 0) + 1
    return out


def sites(path, vf):
    rec = {"path": path, "sha256": hashlib.sha256(open(path, "rb").read()).hexdigest(), "sites": []}
    fm, _cb, _sh = sd.module_funcs(path)
    rec["f_m"] = len(fm)
    with open(path, "rb") as f:
        e = ELFFile(f)
        st = e.get_section_by_name(".symtab")
        syms = list(st.iter_symbols())
        funcs = {}   # section index -> sorted [(start, end, name)]
        for s in syms:
            if s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int) and s["st_size"] and s.name:
                funcs.setdefault(s["st_shndx"], []).append((s["st_value"], s["st_value"] + s["st_size"], s.name))
        for v in funcs.values():
            v.sort()
        defs = {n for v in funcs.values() for (_a, _b, n) in v}

        def func_at(shndx, off):
            v = funcs.get(shndx, [])
            i = bisect.bisect_right(v, (off, 1 << 62, "")) - 1
            if i >= 0 and v[i][0] <= off < v[i][1]:
                return v[i][2]
            return None

        for sec in e.iter_sections():
            if not isinstance(sec, RelocationSection) or sec.name.startswith(".klp.rela."):
                continue
            tgt = sec["sh_info"]
            if tgt not in funcs:
                continue
            for i, r in enumerate(sec.iter_relocations()):
                sy = syms[r["r_info_sym"]]
                if sy["st_info"]["type"] != "STT_FUNC" or sy.name not in defs:
                    continue
                caller = func_at(tgt, r["r_offset"])
                if caller is None or sd.norm(caller) not in fm:
                    continue
                if sd.norm(sy.name) in fm or sy.name == caller:
                    continue
                if vf.get(sy.name, 0) != 1:
                    continue
                rec["sites"].append({"rela": sec.name, "i": i, "offset": r["r_offset"], "type": r["r_info_type"],
                                     "addend": r["r_addend"], "caller": caller, "callee": sy.name})
    return rec


def main():
    vf = vmlinux_funcs(sys.argv[1])
    for p in sys.argv[2:]:
        try:
            print(json.dumps(sites(p, vf)), flush=True)
        except Exception as ex:  # noqa: BLE001
            print(json.dumps({"path": p, "error": repr(ex)}), flush=True)


if __name__ == "__main__":
    main()
