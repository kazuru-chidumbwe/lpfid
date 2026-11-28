"""S48 final tallies: frozen tool, and with addenda (A2 data rule and line check, A3 line check). Read-only."""
import json, collections, math

H = "/home/test/s48/"


def load(f):
    try:
        return [json.loads(l) for l in open(H + f) if l.strip()]
    except FileNotFoundError:
        return []


def key(r):
    return (r["pkg"], r.get("unit"), r.get("ko"))


def merge(base, *over):
    """frozen rows, replaced by the addendum rescore where one exists (rows without a module are not rescored)"""
    d = {key(r): r for r in base}
    for o in over:
        for r in o:
            d[key(r)] = r
    return list(d.values())


fz = load("results-census.jsonl")
a3 = load("results-census-a3.jsonl")
a3p = {r["pkg"] for r in a3}           # the five rebuilt packages replace all their frozen rows
sets = {
    "amzn-heldout": (load("results-heldout.jsonl"), merge(load("results-heldout.jsonl"), load("results-heldout-a2.jsonl"))),
    "amzn-census": (fz, [r for r in merge(fz, load("results-census-a2.jsonl")) if r["pkg"] not in a3p] + a3),
    "rhel": (load("results-rhel.jsonl"), load("results-rhel-a2.jsonl")),
    "openeuler": (load("results-oe.jsonl"), merge(load("results-oe.jsonl"), load("results-oe-a2.jsonl"))),
    "anolis": (load("results-anolis.jsonl"), merge(load("results-anolis.jsonl"), load("results-anolis-a2.jsonl"))),
}
V = ["SCOPE_COMPLETE", "SCOPE_CANDIDATE", "PARTIAL_HEADER", "REFBUILD_FAIL", "NO_MODULE"]
SHORT = {v: v.split("_", 1)[1] for v in V}


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    s = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - s) / d, (c + s) / d)


tot = {"frozen": collections.Counter(), "addenda": collections.Counter()}
uniq = {"frozen": {}, "addenda": {}}
for name, (f, a) in sets.items():
    for tag, rows in (("frozen", f), ("addenda", a)):
        c = collections.Counter(r["verdict"] for r in rows)
        tot[tag] += c
        print(f"{name:13s} {tag:8s} rows {len(rows):3d} " + " ".join(f"{SHORT[v]}={c[v]}" for v in V))
        for r in rows:
            if r["verdict"] in ("SCOPE_COMPLETE", "SCOPE_CANDIDATE"):
                # one patch per CVE unit; a cumulative release (unit "all": RHEL, openEuler) counts as one per release
                unit = r.get("unit")
                u = (name.split("-")[0], r["pkg"] if unit in (None, "all") else str(unit).split(".")[0])
                prev = uniq[tag].get(u)
                uniq[tag][u] = "SCOPE_CANDIDATE" if "SCOPE_CANDIDATE" in (prev, r["verdict"]) else "SCOPE_COMPLETE"
for tag in tot:
    c = tot[tag]
    n = c["SCOPE_COMPLETE"] + c["SCOPE_CANDIDATE"]
    k = c["SCOPE_CANDIDATE"]
    lo, hi = wilson(k, n)
    print(f"TOTAL {tag}: " + " ".join(f"{SHORT[v]}={c[v]}" for v in V)
          + f" | judged {n}, candidate {k}, rate {k / n:.4f}, Wilson95 [{lo:.4f}, {hi:.4f}]")
    u = uniq[tag]
    uk = sum(v == "SCOPE_CANDIDATE" for v in u.values())
    lo, hi = wilson(uk, len(u))
    print(f"  unique (distribution, patch): {len(u)}, candidate {uk}, Wilson95 [{lo:.4f}, {hi:.4f}]")

ctl = collections.Counter()
for name, (_, a) in sets.items():
    dist = name.split("-")[0]
    for r in a:
        if r["verdict"] not in ("SCOPE_COMPLETE", "SCOPE_CANDIDATE", "PARTIAL_HEADER"):
            continue
        if isinstance(r.get("C1"), str):
            ctl["C1 note: " + r["C1"][:60]] += 1
        elif r.get("C1"):
            ctl["C1 rows"] += 1
            ctl["C1 rows differ"] += bool(r["C1"].get("differ"))
        if isinstance(r.get("C2"), str):
            ctl["C2 note: " + r["C2"][:60]] += 1
        elif r.get("C2"):
            ctl["C2 rows " + dist] += 1
            ctl["C2 funcs equal"] += r["C2"]["equal"]
            ctl["C2 funcs differ"] += len(r["C2"]["differ"])
            ctl["C2 funcs no_ref"] += len(r["C2"]["no_ref"])
        if isinstance(r.get("C3"), str):
            ctl["C3 note: " + r["C3"][:60]] += 1
        elif r.get("C3"):
            ctl["C3 rows " + dist] += 1
            ctl["C3 agree funcs"] += r["C3"]["agree"]
            ctl["C3 only_ours funcs"] += len(r["C3"]["only_ours"])
            ctl["C3 only_kpatch funcs"] += len(r["C3"]["only_kpatch"])
            ctl["C3 rows exact"] += not r["C3"]["only_ours"] and not r["C3"]["only_kpatch"]
        if r.get("C4"):
            ctl["C4 rows"] += 1
            ctl["C4 caught"] += bool(r["C4"].get("reported_missing"))
for k in sorted(ctl):
    print(f"{k}: {ctl[k]}")
