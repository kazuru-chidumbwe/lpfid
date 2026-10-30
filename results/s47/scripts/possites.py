#!/usr/bin/env python3
"""Count the position sites the sympos check actually tested on unmodified shipped modules: klp relocations whose
name has more than one copy in the target object. Runs census oracle v2.1 unchanged, with its sympos_check wrapped
to keep every finding (the oracle's own output keeps only non-CONSISTENT ones).
usage: possites.py <oracle.py> <corpus> <unit_name> <ko> <vmlinux> <modules_dir|-> <ref.o>...  -> one JSON line"""
import contextlib, importlib.util, io, json, os, sys

orc, corpus, unit, ko, vml, mdir, *refs = sys.argv[1:]
if len(refs) == 1 and os.path.isdir(refs[0]):   # a reference directory: every .o under it
    refs = sorted(str(p) for p in __import__("pathlib").Path(refs[0]).rglob("*.o"))
spec = importlib.util.spec_from_file_location("orc", orc)
m = importlib.util.module_from_spec(spec)
sys.argv = [orc]
spec.loader.exec_module(m)
KEEP = []
orig = m.sympos_check


def sympos_all(mod, rfiles, vmlinux, modules_dir):
    findings, seen = [], set()
    for func, symname in mod.klp_relocs():
        mm = m.KLP_SYM_FULL.match(symname or "")
        if not mm or (func, symname) in seen:
            continue
        seen.add((func, symname))
        obj, name, pos = mm.group("obj"), mm.group("name"), int(mm.group("pos"))
        if obj == "vmlinux":
            index = m.symbol_index(vmlinux, by_address=True)
        else:
            from pathlib import Path
            cand = list(Path(modules_dir).rglob(f"{obj}.ko")) if modules_dir else []
            if not cand:
                findings.append({"symbol": symname, "copies": None})
                continue
            index = m.symbol_index(str(cand[0]), by_address=False)
        findings.append({"function": func, "symbol": symname, "copies": len(index.get(name, [])), "pos": pos})
    KEEP.extend(findings)
    return orig(mod, rfiles, vmlinux, modules_dir)


m.sympos_check = sympos_all
args = [orc, ko, *refs, "--vmlinux", vml] + (["--modules-dir", mdir] if mdir != "-" else [])
sys.argv = args
out = io.StringIO()
with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
    try:
        m.main()
    except SystemExit:
        pass
try:
    v = json.loads(out.getvalue())
    sv = v.get("sympos_verdict")
except Exception:
    sv = "ERROR"
dup = [f for f in KEEP if (f.get("copies") or 0) > 1]
print(json.dumps({"corpus": corpus, "unit": unit, "ko": os.path.basename(ko), "sympos": sv, "sites": len(KEEP),
                  "dup_sites": len(dup), "no_target": sum(1 for f in KEEP if f.get("copies") is None),
                  "dup": [[f["function"], f["symbol"], f["copies"]] for f in dup]}))
