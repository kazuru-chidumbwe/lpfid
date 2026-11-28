#!/usr/bin/env python3
"""S49 Part B (internal/S49-PREREG-2026-11-07.md): does a fix change a .part clone with its own ftrace entry while
its parent stays the same? Uses the frozen S48 A2 tool for object tables, names and the ftrace test.

usage: precond.py <fix out dir with O/ and L/>   -> one JSON object on stdout
"""
import importlib.util, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("scope_diff_a2", HERE / "scope_diff_a2.py")
sd = importlib.util.module_from_spec(spec); spec.loader.exec_module(sd)
PART = re.compile(r"^(.+)\.part\.N$")


def main():
    D = Path(sys.argv[1])
    O, L = sd.objects(D / "O"), sd.objects(D / "L")
    rows, unpaired, n_changed = [], sorted(set(O) ^ set(L)), 0
    for rel in sorted(set(O) & set(L)):
        o, l = sd.Obj(str(O[rel])), sd.Obj(str(L[rel]))
        fo, _ = o.table("STT_FUNC"); fl, _ = l.table("STT_FUNC")
        changed = set()
        for k in fo.keys() & fl.keys():
            if fo[k] != fl[k]:
                # the A2 tool's rule: a .cold part is code of its parent
                changed.add(k[:-5] if k.endswith(".cold") and k[:-5] in fo else k)
        n_changed += len(changed)
        for k in sorted(changed):
            m = PART.match(k)
            if not m:
                continue
            parent = m.group(1)
            syms = [s for s in o.syms if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and sd.norm(s.name) == k]
            entry = any(o.has_fentry(s) for s in syms)
            if parent not in fo:
                cls = "NO_PARENT"
            elif parent in changed:
                cls = "WITH_PARENT"
            elif not entry:
                cls = "NO_ENTRY"
            else:
                cls = "PRECOND"
            rows.append({"object": rel, "clone": k, "parent": parent, "entry": entry, "class": cls})
    classes = {r["class"] for r in rows}
    verdict = "PRECOND" if "PRECOND" in classes else ("CLONE_SAFE" if rows else "NO_CLONE")
    if unpaired:
        verdict = "OBJ_FAIL"
    print(json.dumps({"verdict": verdict, "changed_functions": n_changed, "clones": rows, "unpaired": unpaired}))


if __name__ == "__main__":
    main()
