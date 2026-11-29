#!/usr/bin/env python3
"""S54 candidate triage T1 (static reach via replaced callers), per the S54-PREREG amendment of 19 Nov 2026.

Runs inside s54-builder-sle (binutils). For every PARTIAL_HEADER row whose full-rule verdict is SCOPE_CANDIDATE (28 Nov variant of s54_t1_reach.py) of results.jsonl and every left-out function f
of class CANDIDATE (the scorer's "missing" list), in the unit's O object of f:
  callers(f)  = functions whose code carries a relocation to f (objdump -dr), names normalised (.isra.N etc.)
  local(f)    = f is a local (t) symbol in O
  replaced    = module klp table names (scorer's f_m) plus klpp_<name> definitions in the module
  module_copy = the module defines a local symbol with f's normalised name
f is REACHED_VIA_CALLERS when local(f), module_copy, and every caller is replaced or is itself local, left out and
REACHED_VIA_CALLERS (recursion). Otherwise GLOBAL or UNREPLACED_CALLER (named). One JSON line per (unit, f).
Usage (in the container, /s54 = the build host's S54 directory): python3 s54_t1_reach.py /s54 > /s54/t1-reach.jsonl
"""
import json
import os
import re
import subprocess
import sys

S = sys.argv[1]
NORM = re.compile(r"\.(isra|constprop|part|cold|lto_priv|llvm)\.\d+")


def norm(name):
    return NORM.sub(lambda m: "." + m.group(1) + ".N", name)


def run(cmd):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True).stdout


def symbols(path):
    out = {}
    for line in run(["nm", path]).splitlines():
        w = line.split()
        if len(w) == 3:
            out.setdefault(norm(w[2]), set()).add(w[1])
    return out


def callers_of(obj):
    """{normalised target: set(normalised referencing function)} from relocations inside function bodies."""
    refs, fn = {}, None
    for line in run(["objdump", "-dr", "--no-show-raw-insn", obj]).splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
        if m:
            fn = norm(m.group(1))
            continue
        m = re.search(r"\sR_X86_64_\w+\s+([^\s+-]+)", line)
        if m and fn:
            tgt = m.group(1)
            if tgt.startswith(".text."):          # local functions are referenced through their section symbol
                tgt = tgt[len(".text."):]
            refs.setdefault(norm(tgt), set()).add(fn)
    return refs


import glob
rows, seen_units = [], set()
for fpath in [os.path.join(S, "results.jsonl")] + sorted(glob.glob(os.path.join(S, "results-w*.jsonl"))):
    for l in open(fpath):
        if not l.strip():
            continue
        r = json.loads(l)
        if r.get("pkg") in seen_units:
            continue
        seen_units.add(r.get("pkg"))
        rows.append(r)
for r in rows:
    if not (r.get("verdict") == "PARTIAL_HEADER" and r.get("verdict_full") == "SCOPE_CANDIDATE"):
        continue
    unit = r["pkg"]
    out = os.path.join(S, "out", unit)
    kos = [os.path.join(out, "ko", k) for k in sorted(os.listdir(os.path.join(out, "ko"))) if k.endswith(".ko")]
    msym = {}
    for k in kos:
        for n, t in symbols(k).items():
            msym.setdefault(n, set()).update(t)
    replaced = {norm(x) for x in r.get("f_m", [])} | {n[len("klpp_"):] for n in msym if n.startswith("klpp_")}
    missing = [m for m in r.get("missing", []) if m.get("class") == "CANDIDATE"]
    left = {norm(m["function"]) for m in missing}
    cache = {}
    for m in missing:
        f, objrel = norm(m["function"]), m["object"]
        obj = os.path.join(out, "all", "O", objrel)
        if not os.path.exists(obj):
            print(json.dumps({"pkg": unit, "function": f, "object": objrel, "t1": "NO_OBJECT"}))
            continue
        if obj not in cache:
            cache[obj] = (symbols(obj), callers_of(obj))
        osym, refs = cache[obj]

        def reached(g, seen):
            if g in seen:
                return True, []
            seen = seen | {g}
            types = osym.get(g, set())
            if not types or not all(t.islower() for t in types):
                near = sorted(k for k in osym if k.split(".")[0] == g.split(".")[0])[:4]
                return False, [f"{g}: not local (types {sorted(types)}, same-stem symbols {near})"]
            if g not in msym:
                return False, [f"{g}: no module copy"]
            bad = []
            for c in sorted(refs.get(g, set())):
                if c == g or c in replaced:
                    continue
                if c in left or norm(c) in left:
                    ok, why = reached(c, seen)
                    if not ok:
                        bad += why
                    continue
                bad.append(f"{g}: caller {c} not replaced")
            return not bad, bad

        ok, why = reached(f, frozenset())
        types = osym.get(f, set())
        verdict = "REACHED_VIA_CALLERS" if ok else ("GLOBAL" if types and not all(t.islower() for t in types)
                                                     else "UNREPLACED_CALLER")
        print(json.dumps({"pkg": unit, "function": f, "object": objrel, "t1": verdict,
                          "callers": sorted(refs.get(f, set())), "module_copy": f in msym, "why": why}))
