#!/usr/bin/env python3
"""S50 Part R/G4 classification of ~/s50/replay/rows.jsonl (internal/S50-PREREG-2026-11-15.md + addendum 16 Nov).

R0: tool `base` reproduces every kept output object (rc 0 or 3, sha equal); fixes failing R0 leave the panel.
rev-<c>:  reference base.        pair-<c>/parent: reference pair-<c>/fix.        v0.9.10, oe-0.9.9-19: reference base (G4).
Per (commit, fix): NA (both error), LOUD (only the defective tool errors), FIX_ERROR (only the reference errors),
SAME (all outputs equal), DIFF (some output differs; the differing objects and table changes are listed).
Writes ~/s50/replay/summary.json and prints a table.
"""
import collections, json, sys
from pathlib import Path

R = Path.home() / "s50/replay"


def ok(row):
    return "error" not in row and all(o.get("new_object") or o.get("rc") in (0, 3) for o in row["objects"])


def outs(row):
    return {o["obj"]: (o.get("out_sha256"), tuple(o.get("table") or ())) for o in row["objects"] if not o.get("new_object")}


def main():
    rows = {}
    for l in open(R / "rows.jsonl"):
        r = json.loads(l)
        rows[(r["tool"], r["fix"])] = r
    fixes = sorted({f for _, f in rows})
    r0 = {}
    for f in fixes:
        b = rows.get(("base", f))
        r0[f] = bool(b) and ok(b) and all(o.get("new_object") or o.get("out_sha256") == o.get("kept_sha256")
                                          for o in b["objects"])
    panel = [f for f in fixes if r0[f]]
    tools = sorted({t for t, _ in rows})
    pairs = {}
    for t in tools:
        if t.startswith("rev-"):
            pairs[t[4:]] = ("rev", t, "base")
        elif t.startswith("pair-") and t.endswith("/parent"):
            pairs[t[5:-7]] = ("pair", t, t[:-7] + "/fix")
        elif t in ("v0.9.10", "oe-0.9.9-19"):
            pairs[t] = ("g4", t, "base")
    res = {}
    for c, (kind, bad, ref) in sorted(pairs.items()):
        per = {}
        for f in panel:
            a, b = rows.get((bad, f)), rows.get((ref, f))
            if not a or not b:
                per[f] = "MISSING"; continue
            oa, ob = ok(a), ok(b)
            if not oa and not ob:
                per[f] = "NA"
            elif not oa:
                per[f] = "LOUD"
            elif not ob:
                per[f] = "FIX_ERROR"
            else:
                da, db = outs(a), outs(b)
                diff = sorted(k for k in set(da) | set(db) if da.get(k) != db.get(k))
                per[f] = "SAME" if not diff else {"DIFF": diff,
                                                 "table_bad": {k: list(da.get(k, (None, ()))[1]) for k in diff},
                                                 "table_ref": {k: list(db.get(k, (None, ()))[1]) for k in diff}}
        cnt = collections.Counter(v if isinstance(v, str) else "DIFF" for v in per.values())
        res[c] = {"kind": kind, "tool": bad, "reference": ref, "counts": dict(cnt),
                  "diff_fixes": sorted(f for f, v in per.items() if isinstance(v, dict)),
                  "loud_fixes": sorted(f for f, v in per.items() if v == "LOUD")[:10], "detail": per}
    summ = {"fixes": len(fixes), "r0_pass": len(panel), "r0_fail": sorted(f for f in fixes if not r0[f]),
            "commits": res}
    (R / "summary.json").write_text(json.dumps(summ, indent=1))
    print(f"fixes {len(fixes)}, R0 pass {len(panel)}, fail {summ['r0_fail']}")
    for c, v in res.items():
        print(f"{v['kind']:4} {c:12} {json.dumps(v['counts'])}  diff: {' '.join(v['diff_fixes'][:6])}")


if __name__ == "__main__":
    main()
