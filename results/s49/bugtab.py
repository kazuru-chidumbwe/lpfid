# S49 root cause check for klp-build candidates: is every O-vs-L difference of a MISSING function a reference into
# __bug_table whose entry (bytes with relocation fields zeroed + relocation targets) is identical in O and L?
import sys, json
sys.path.insert(0, "/home/test/s49/bin")
import scope_diff_a2 as sd
def entry(obj, off, size=16):
    sec = next(s for s in obj.secs if s.name == "__bug_table")
    idx = obj.secs.index(sec)
    raw = bytearray(sec.data()[off:off + size]); rels = []
    for r in obj.rel.get(idx, []):
        if off <= r["r_offset"] < off + size:
            n = sd.FIELD.get(r["r_info_type"], 4); o = r["r_offset"] - off
            raw[o:o + n] = b"\0" * n; rels.append((o, r["r_info_type"], obj.target(r, 0)))
    return bytes(raw), tuple(sorted(rels))
D = sys.argv[1]; rec = json.loads(sys.argv[2])
out = {"cve": rec["cve"], "functions": 0, "bugtab_only": 0, "other": []}
cache = {}
for m in rec["missing"]:
    rel, fn = m["object"], m["function"]
    if rel not in cache: cache[rel] = (sd.Obj(f"{D}/O/{rel}"), sd.Obj(f"{D}/L/{rel}"))
    o, l = cache[rel]
    a = o.table("STT_FUNC")[0][fn]; b = l.table("STT_FUNC")[0][fn]
    out["functions"] += 1; ok = len(a) == len(b)
    for (ba, ra), (bb, rb) in zip(a, b):
        if ba != bb or len(ra) != len(rb): ok = False; break
        for x, y in zip(ra, rb):
            if x == y: continue
            if x[0] == y[0] and x[1] == y[1] and x[2][0] == y[2][0] == "sec" and x[2][1] == y[2][1] == "__bug_table" \
               and entry(o, x[2][2]) == entry(l, y[2][2]):
                continue
            ok = False
    if ok: out["bugtab_only"] += 1
    else: out["other"].append(fn)
print(json.dumps(out))
