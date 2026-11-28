"""S48: detail of C3 rows that are not exact and of C2 functions without a reference object. Read-only."""
import json, collections

H = "/home/test/s48/"
rows = []
for f in ("results-heldout-a2.jsonl", "results-census-a2.jsonl", "results-census-a3.jsonl",
          "results-rhel-a2.jsonl", "results-oe-a2.jsonl", "results-anolis-a2.jsonl"):
    for l in open(H + f):
        r = json.loads(l)
        r["_set"] = f
        rows.append(r)
seen = set()
c3 = collections.Counter()
c2 = collections.Counter()
for r in rows:
    k = (r["pkg"], r.get("unit"), r.get("ko"))
    if k in seen or r["verdict"] not in ("SCOPE_COMPLETE", "SCOPE_CANDIDATE", "PARTIAL_HEADER"):
        continue
    seen.add(k)
    if isinstance(r.get("C3"), dict) and (r["C3"]["only_ours"] or r["C3"]["only_kpatch"]):
        c3[(r.get("unit"), tuple(r["C3"]["only_ours"]), tuple(r["C3"]["only_kpatch"]), r["verdict"])] += 1
    if isinstance(r.get("C2"), dict) and r["C2"]["no_ref"]:
        c2[(r["_set"].split("-")[1], r.get("unit"), tuple(r["C2"]["no_ref"])[:4], len(r["C2"]["no_ref"]))] += 1
    if isinstance(r.get("C2"), str):
        c2[(r["_set"], r["pkg"], r.get("unit"), r["C2"])] += 1
print("C3 not exact: unit | only_ours | only_kpatch | verdict | rows")
for k, n in c3.most_common():
    print(" ", k, n)
print("C2 no_ref: set | unit | first funcs | count | rows")
for k, n in c2.most_common():
    print(" ", k, n)
