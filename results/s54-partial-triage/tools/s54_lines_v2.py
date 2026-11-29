#!/usr/bin/env python3
"""S54 SUSE candidate triage, line level (protocol internal/TRIAGE-S54-S56U-PROTOCOL-2026-11-25.md; same method as
lab/s56u2/TRIAGE-RESULT-2026-11-28.md). For every PARTIAL_HEADER unit whose full-rule verdict is SCOPE_CANDIDATE (28 Nov variant) and every left-out function that T1 did not
resolve (t1 != REACHED_VIA_CALLERS): map every line the unit's fix patches change to its function by DWARF
decl_line in the patched reference objects P, then report whether f holds a changed line, or inlines a function
that does, and which patch files change it. Read-only on the frozen results. Run in the build host's S54 directory:
  PYTHONPATH=<pyelftools> python3 s54_lines.py > s54-lines.jsonl ; summary on stderr.
v2 (28 Nov 2026): the changed lines come from truelines/<unit>.json (truelines.py: each patch applied to the unit's O
tree, its changed lines mapped into the numbering of the final patched files), not from the @@ numbers of the patch
files, which SUSE's backports carry from upstream and patch(1) applies with an offset. MODE=cand (SCOPE_CANDIDATE
units, T1 file t1-reach-final.jsonl) or MODE=partial (PARTIAL_HEADER with full-rule SCOPE_CANDIDATE, t1-reach-partial.jsonl)."""
import collections, glob, json, os, re, sys
from elftools.elf.elffile import ELFFile

SUF = re.compile(r"(\.(isra|constprop|part|cold|llvm)(\.N|\.\d+)?)+$")
MODE = os.environ.get("MODE", "partial")
res = {}
for l in open("results.jsonl"):
    r = json.loads(l)
    if (MODE == "cand" and r.get("verdict") == "SCOPE_CANDIDATE") or             (MODE == "partial" and r.get("verdict") == "PARTIAL_HEADER" and r.get("verdict_full") == "SCOPE_CANDIDATE"):
        res[r["pkg"]] = r
t1 = collections.defaultdict(dict)
for l in open("t1-reach-final.jsonl" if MODE == "cand" else "t1-reach-partial.jsonl"):
    r = json.loads(l)
    t1[r["pkg"]][SUF.sub("", r["function"])] = r["t1"]


def changed_lines(patch):
    out, cur, n = {}, None, 0
    for line in open(patch, errors="replace"):
        if line.startswith("+++ "):
            cur = line[4:].strip(); cur = cur[2:] if cur.startswith("b/") else cur; continue
        m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)", line)
        if m:
            n = int(m.group(1)); continue
        if cur is None or line.startswith(("--- ", "diff ")):
            continue
        if line.startswith("+"):
            out.setdefault(cur, set()).add(n); n += 1
        elif line.startswith("-"):
            out.setdefault(cur, set()).add(n)
        elif line.startswith(" "):
            n += 1
    return out


cache = {}


def dwarf(obj, src):
    key = (obj, src)
    if key in cache:
        return cache[key]
    decl, inl = {}, {}
    e = ELFFile(open(obj, "rb"))
    if e.has_dwarf_info():
        d = e.get_dwarf_info()
        for cu in d.iter_CUs():
            lp = d.line_program_for_CU(cu)
            files = {}
            if lp:
                for i, fe in enumerate(lp["file_entry"]):
                    files[i if lp["version"] >= 5 else i + 1] = fe.name.decode()
            for die in cu.iter_DIEs():
                if die.tag != "DW_TAG_subprogram":
                    continue
                a = die.attributes
                if "DW_AT_name" in a and "DW_AT_decl_line" in a and "DW_AT_decl_file" in a:
                    nm = a["DW_AT_name"].value.decode()
                    if os.path.basename(files.get(a["DW_AT_decl_file"].value, "")) == os.path.basename(src) \
                            and not nm.startswith("__compiletime_assert"):
                        decl[nm] = a["DW_AT_decl_line"].value
                if "DW_AT_low_pc" in a or "DW_AT_ranges" in a:
                    nm = a.get("DW_AT_name")
                    if not nm and "DW_AT_abstract_origin" in a:
                        nm = die.get_DIE_from_attribute("DW_AT_abstract_origin").attributes.get("DW_AT_name")
                    if not nm:
                        continue
                    s, stack = set(), list(die.iter_children())
                    while stack:
                        c = stack.pop()
                        if c.tag == "DW_TAG_inlined_subroutine" and "DW_AT_abstract_origin" in c.attributes:
                            o = c.get_DIE_from_attribute("DW_AT_abstract_origin").attributes.get("DW_AT_name")
                            if o:
                                s.add(o.value.decode())
                        stack.extend(c.iter_children())
                    inl.setdefault(nm.value.decode(), set()).update(s)
    cache[key] = (decl, inl)
    return decl, inl


summary = collections.Counter()
SH, NSH = int(os.environ.get("SHARD", "0")), int(os.environ.get("NSHARD", "1"))
for i_, (pkg, r) in enumerate(sorted(res.items())):
    if i_ % NSH != SH:
        continue
    left = {SUF.sub("", m["function"]): m.get("object") for m in r["missing"]}
    left = {f: o for f, o in left.items() if t1[pkg].get(f) != "REACHED_VIA_CALLERS"}
    if not left:
        continue
    changed = collections.defaultdict(set)   # function -> patch files that change it
    inl_all = {}
    tl = json.load(open(f"truelines/{pkg}.json"))
    for p in sorted(glob.glob(f"out/{pkg}/patches/*.patch")):
        for src, ls in tl.get(os.path.basename(p), {}).items():
            obj = f"out/{pkg}/all/P/{src[:-2]}.o" if src.endswith(".c") else None
            if not obj or not os.path.exists(obj):
                continue
            decl, inl = dwarf(obj, src)
            inl_all.update(inl)
            order = sorted(decl.items(), key=lambda kv: kv[1])
            for ln in ls:
                owner = None
                for nm, dl in order:
                    if dl <= ln:
                        owner = nm
                    else:
                        break
                changed[owner or "GLOBAL"].add(os.path.basename(p))
    for f, obj in sorted(left.items()):
        own = sorted(changed.get(f, set()))
        via = {g: sorted(changed[g]) for g in inl_all.get(f, set()) if g in changed}
        v = "OWN" if own else ("INLINED" if via else ("NO_FIX_LINE" if f in inl_all else "NO_DIE"))
        summary[v] += 1
        print(json.dumps({"pkg": pkg, "function": f, "object": obj, "t1": t1[pkg].get(f), "lines": v,
                          "own_patches": own, "inlined": via}))
print(dict(summary), file=sys.stderr)
