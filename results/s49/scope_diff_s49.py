#!/usr/bin/env python3
"""S49 variant (internal/S49-PREREG-2026-11-07.md, Part C): the S48 A2 tool plus AArch64 support, gated on
e_machine == EM_AARCH64 so x86-64 results are unchanged: AArch64 data field widths, no x86 decoding, and the ftrace
entry found as a `bl _mcount` relocation (-pg) or a __patchable_function_entries entry in the first 8 bytes.
S48 scope check (internal/S48-PREREG-2026-10-30.md), addendum A2 version: data groups compared member by member,
printk index records reported apart. Does a livepatch module replace every function whose compiled code its fix
changes?

usage: scope_diff.py --module M.ko --orig O_DIR --lines L_DIR [--patched P_DIR] [--patch F.patch ...] [--drop NAME]
  O_DIR, L_DIR, P_DIR hold the touched objects at their tree paths (unpatched; patched after fix-patch-lines; patched).
  JSON on stdout.

Per function (STT_FUNC, size > 0) the content is its bytes with relocation fields zeroed plus its relocations in
offset order as (offset, type, target, effective addend). Names are normalised for compiler clone and counter
suffixes. F_delta = functions in O and L whose content differs; NEW = L only; GONE = O only. Data objects
(STT_OBJECT) are compared the same way. F_M = function symbols named by the module's replacement table
(.rela.kpatch.funcs or .rela__klp_funcs). MISSING = F_delta - F_M; EXTRA = F_M - F_delta - NEW.
"""
import argparse, collections, json, os, re, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

PCREL = {2, 4, 9, 24, 26, 41, 42}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
FIELD = {1: 8, 2: 4, 4: 4, 9: 4, 10: 4, 11: 4, 24: 8, 26: 4, 41: 4, 42: 4}   # relocation type -> field bytes
FIELD_A64 = {257: 8, 258: 4, 260: 8, 261: 4}   # R_AARCH64_ABS64, ABS32, PREL64, PREL32; instruction types 4
CLONE = re.compile(r"\.(constprop|isra|part|cold|localalias|lto_priv)\.\d+")
NUM = re.compile(r"\.\d+$")
UNIQ = re.compile(r"(__UNIQUE_ID_\w*?)_?\d+")


def norm(name):
    """Compiler clone suffixes and build-dependent counters removed; the base name stays."""
    if not name:
        return name
    n = CLONE.sub(lambda m: "." + m.group(1) + ".N", name)
    n = UNIQ.sub(lambda m: m.group(1) + "_N", n)
    n = NUM.sub(".N", n)
    return n


class Obj:
    def __init__(self, path):
        self.path = path
        self.e = ELFFile(open(path, "rb"))
        self.secs = list(self.e.iter_sections())
        st = self.e.get_section_by_name(".symtab")
        self.syms = list(st.iter_symbols()) if st else []
        self.rel = collections.defaultdict(list)        # section index -> relocations
        for rs in self.secs:
            if isinstance(rs, RelocationSection):
                self.rel[rs["sh_info"]].extend(rs.iter_relocations())
        self.a64 = self.e["e_machine"] == "EM_AARCH64"
        self.pfe = None                                 # AArch64: (section index, offset) of patchable entries
        self.by_sec = collections.defaultdict(list)
        for s in self.syms:
            if isinstance(s["st_shndx"], int) and s.name and s["st_info"]["type"] in ("STT_FUNC", "STT_OBJECT"):
                self.by_sec[s["st_shndx"]].append(s)

    def covering(self, shndx, off):
        for s in self.by_sec.get(shndx, []):
            if s["st_value"] <= off < s["st_value"] + max(s["st_size"], 1):
                return s.name, off - s["st_value"]
        return None

    def target(self, r, bias):
        sym = self.syms[r["r_info_sym"]]
        eff = r["r_addend"] + bias
        if sym["st_info"]["type"] != "STT_SECTION":
            return ("sym", norm(sym.name), eff)
        sec = self.secs[sym["st_shndx"]]
        off = sym["st_value"] + eff
        if sec["sh_flags"] & 0x20 or sec.name.startswith(".rodata.str"):
            d = sec.data()
            if 0 <= off < len(d):
                end = d.find(b"\0", off)
                return ("str", d[off:end if end >= 0 else len(d)].decode("latin1"), 0)
            return ("str", "@" + str(off), 0)
        c = self.covering(sym["st_shndx"], off)
        if c:
            return ("sym", norm(c[0]), c[1])
        return ("sec", norm(re.sub(r"\.\d+", ".N", sec.name)), off)

    def content(self, s):
        """Bytes with relocation fields zeroed, and the relocations as (offset, type, target)."""
        sh = s["st_shndx"]
        sec = self.secs[sh]
        base, size = s["st_value"], s["st_size"]
        if sec["sh_type"] == "SHT_NOBITS":
            return ("bss", size), ()
        raw = bytearray(sec.data()[base:base + size])
        code = bool(sec["sh_flags"] & 0x4)
        insns = list(MD.disasm(bytes(raw), base)) if code and not self.a64 else []
        rels = []
        for r in self.rel.get(sh, []):
            o = r["r_offset"]
            if not base <= o < base + size:
                continue
            t = r["r_info_type"]
            n = (FIELD_A64 if self.a64 else FIELD).get(t, 4)
            raw[o - base:o - base + n] = b"\0" * n
            bias = 0
            if code and t in PCREL and not self.a64:
                ins = next((i for i in insns if i.address <= o < i.address + i.size), None)
                bias = (ins.address + ins.size - o) if ins else 4
            rels.append((o - base, t, self.target(r, bias)))
        return bytes(raw), tuple(sorted(rels))

    def table(self, kind):
        """normalised name -> sorted list of contents (several when a name repeats)."""
        out = collections.defaultdict(list)
        meta = {}
        for s in self.syms:
            if s["st_info"]["type"] != kind or not isinstance(s["st_shndx"], int) or not s["st_size"] or not s.name:
                continue
            k = norm(s.name)
            out[k].append(self.content(s))
            sec = self.secs[s["st_shndx"]]
            meta.setdefault(k, {"section": sec.name, "names": []})["names"].append(s.name)
        return {k: sorted(v, key=repr) for k, v in out.items()}, meta

    def has_fentry(self, s):
        sh, base = s["st_shndx"], s["st_value"]
        for r in self.rel.get(sh, []):
            if base <= r["r_offset"] < base + 16:
                n = self.syms[r["r_info_sym"]].name
                if n in ("__fentry__", "mcount", "__mcount"):
                    return True
                if self.a64 and n == "_mcount":
                    return True
        if self.a64:
            if self.pfe is None:
                self.pfe = set()
                for sec in self.secs:
                    if isinstance(sec, RelocationSection) and sec.name == ".rela__patchable_function_entries":
                        for r in sec.iter_relocations():
                            y = self.syms[r["r_info_sym"]]
                            if isinstance(y["st_shndx"], int):
                                self.pfe.add((y["st_shndx"], y["st_value"] + r["r_addend"]))
            return any(sh == x and base <= off < base + 8 for x, off in self.pfe)
        return False


def objects(d):
    return {str(p.relative_to(d)): p for p in Path(d).rglob("*.o")} if d and os.path.isdir(d) else {}


def module_funcs(ko):
    m = Obj(ko)
    names = set()
    for rs in m.secs:
        if not isinstance(rs, RelocationSection):
            continue
        tgt = m.secs[rs["sh_info"]].name
        if tgt not in (".kpatch.funcs", "__klp_funcs", ".init.klp_funcs", ".klp.funcs"):
            continue
        for r in rs.iter_relocations():
            s = m.syms[r["r_info_sym"]]
            if s["st_info"]["type"] == "STT_FUNC":
                names.add(norm(s.name))
            elif s["st_info"]["type"] == "STT_SECTION" and m.secs[s["st_shndx"]]["sh_flags"] & 0x4:
                c = m.covering(s["st_shndx"], s["st_value"] + r["r_addend"])
                if c:
                    names.add(norm(c[0]))
    hooks = {".kpatch.callbacks.pre_patch", ".kpatch.callbacks.post_patch", ".kpatch.callbacks.pre_unpatch",
             ".kpatch.callbacks.post_unpatch"}
    has_cb = any(s.name in hooks and s["sh_size"] for s in m.secs)
    shadow = any(s.name.startswith("klp_shadow_") for s in m.syms if s["st_shndx"] == "SHN_UNDEF")
    return names, has_cb, shadow


def hunk_lines(patches):
    """file path -> set of new-side line numbers of added lines (and of the line after a pure deletion)."""
    out = collections.defaultdict(set)
    for pf in patches:
        cur, new = None, 0
        for line in open(pf, encoding="utf-8", errors="replace"):
            if line.startswith("+++ "):
                p = line[4:].strip().split("\t")[0]
                cur = p[2:] if p.startswith("b/") else p
                continue
            m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
            if m:
                new = int(m.group(1)); continue
            if cur is None or not line or line.startswith("---"):
                continue
            if line[0] == "+":
                out[cur].add(new); new += 1
            elif line[0] == "-":
                out[cur].add(new)
            elif line[0] == " ":
                new += 1
    return out


def traced(pobj, name, hunks):
    """Does any instruction of the function in the patched object (inlined code included) map to a hunk line?"""
    if not pobj or not hunks:
        return None
    try:
        out = subprocess.run(["objdump", "-dl", "--inlines", f"--disassemble={name}", str(pobj)],
                             capture_output=True, text=True, timeout=120).stdout
    except Exception:
        return None
    for path, lines in hunks.items():
        for m in re.finditer(r"([^\s:]+):(\d+)", out):
            if m.group(1).endswith(path) and int(m.group(2)) in lines:
                return True
    return False


def ignored(patches):
    names = set()
    for pf in patches:
        t = open(pf, encoding="utf-8", errors="replace").read()
        names |= {norm(n) for n in re.findall(r"KPATCH_IGNORE_FUNCTION\(\s*(\w+)\s*\)", t)}
    return names


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--module", required=True)
    ap.add_argument("--orig", required=True)
    ap.add_argument("--lines", required=True)
    ap.add_argument("--patched")
    ap.add_argument("--patch", nargs="*", default=[])
    ap.add_argument("--drop", help="C4: remove this name from F_M")
    a = ap.parse_args()

    O, L, P = objects(a.orig), objects(a.lines), objects(a.patched)
    f_delta, new, gone, d_delta, info = set(), set(), set(), set(), {}
    pfor = {}
    for rel in sorted(set(O) | set(L)):
        if rel not in O or rel not in L:
            info.setdefault("unpaired_objects", []).append(rel); continue
        o, l = Obj(O[rel]), Obj(L[rel])
        fo, mo = o.table("STT_FUNC"); fl, ml = l.table("STT_FUNC")
        for k in fo.keys() & fl.keys():
            if fo[k] != fl[k]:
                # a .cold part is code of its parent function, which the generator replaces as a whole
                p = k[:-5] if k.endswith(".cold") and k[:-5] in fo else k
                f_delta.add(p); pfor[p] = (rel, mo[p], o)
        new |= set(fl) - set(fo); gone |= set(fo) - set(fl)
        do, _ = o.table("STT_OBJECT"); dl, _ = l.table("STT_OBJECT")
        # A2: a name shared by several statics (printk sites, ratelimit states) is compared member by member; a
        # group whose O members all appear unchanged in L only gained members (new data, carried with new code).
        # printk index records (data a relocation of .printk_index points at) are read only through debugfs.
        pidx = {o.target(r, 0)[1] for sec in o.secs if sec.name == ".rela.printk_index" for r in sec.iter_relocations()}
        for k in do.keys() & dl.keys():
            if do[k] == dl[k]:
                continue
            rest, lost = list(dl[k]), 0
            for c in do[k]:
                if c in rest:
                    rest.remove(c)
                else:
                    lost += 1
            if not lost:
                info.setdefault("data_added", []).append(f"{rel}:{k}")
            elif k in pidx:
                info.setdefault("data_printk_index", []).append(f"{rel}:{k}")
            else:
                d_delta.add(k)

    f_m, has_cb, shadow = module_funcs(a.module)
    if a.drop:
        f_m.discard(norm(a.drop))
    ign = ignored(a.patch)
    hunks = hunk_lines(a.patch)
    missing = []
    for k in sorted(f_delta - f_m):
        rel, meta, o = pfor[k]
        osym = next(s for s in o.syms if norm(s.name) == k and s["st_info"]["type"] == "STT_FUNC" and s["st_size"])
        if meta["section"].startswith(".init") or meta["section"].startswith(".exit"):
            cls = "INIT"
        elif not o.has_fentry(osym):
            cls = "NOTRACE"
        elif k in ign:
            cls = "IGNORED"
        else:
            cls = "CANDIDATE"
        row = {"function": k, "object": rel, "class": cls}
        if cls == "CANDIDATE":
            row["traced"] = traced(P.get(rel), meta["names"][0], hunks)
        missing.append(row)
    extra = sorted(f_m - f_delta - new)
    cand = [m for m in missing if m["class"] == "CANDIDATE"]
    data_unhandled = sorted(d_delta) if d_delta and not (has_cb or shadow) else []
    verdict = "SCOPE_CANDIDATE" if cand or data_unhandled else "SCOPE_COMPLETE"
    print(json.dumps({"module": os.path.basename(a.module), "verdict": verdict, "f_delta": sorted(f_delta),
                      "f_m": sorted(f_m), "new": sorted(new), "gone": sorted(gone), "missing": missing,
                      "extra": extra, "data_changed": sorted(d_delta), "callbacks": has_cb, "shadow": shadow,
                      "data_unhandled": data_unhandled, **info}))


if __name__ == "__main__":
    main()
