#!/usr/bin/env python3
"""S54 78-candidate triage, recount with the corrected line step (lines-v2/s54-lines-v2-cand.jsonl), 28 Nov 2026.
Per left-out function f that holds or inlines a changed line (init/cleanup excluded):
  CALLERS   every caller of f in the reference object (T1 record) is registered by the livepatch, directly or through
            a left-out function that passes this test (GLOBAL functions: shipped-kernel callers checked separately);
  REACH_G   f only inlines the changed mptcp_schedule_work, which every affected shipped kernel calls out of line
            from f, and which the livepatch registers (shipped-mptcp78 and shipped-calls.jsonl);
  OUTSIDE   f changes only through the CVE-2026-43503 patch; the unit's livepatch claims CVE-2026-43284 only;
  EXIT      f is the module's exit function.
A unit's class is the set of classes of its functions; a unit with no such f is CODEGEN (T1 left nothing: T1).
Run in the build host's S54 directory."""
import collections, json, re

SUF = re.compile(r"(\.(isra|constprop|part|cold|llvm)(\.N|\.\d+)?)+$")
n = lambda s: SUF.sub("", s)
res = {json.loads(l)["pkg"]: json.loads(l) for l in open("results.jsonl")}
cand = sorted(p for p, r in res.items() if r.get("verdict") == "SCOPE_CANDIDATE")
t1 = collections.defaultdict(dict)
for l in open("t1-reach-final.jsonl"):
    r = json.loads(l)
    t1[r["pkg"]][n(r["function"])] = r
rows = collections.defaultdict(list)
for l in open("lines-v2/s54-lines-v2-cand.jsonl"):
    r = json.loads(l)
    rows[r["pkg"]].append(r)
MPTCP = {"__mptcp_data_acked", "__mptcp_subflow_push_pending", "mptcp_data_ready", "mptcp_retransmit_timer",
         "mptcp_subflow_shutdown", "mptcp_timeout_timer"}
S43503 = "net-skbuff-propagate-shared-frag-marker"
unit_cls, detail = {}, collections.Counter()
for u in cand:
    if not rows[u]:
        unit_cls[u] = ("T1",); continue
    fm = {n(x) for x in res[u]["f_m"]}
    pos = {n(r["function"]): r for r in rows[u] if r["lines"] in ("OWN", "INLINED")
           and r["function"] not in ("init_module", "cleanup_module")}

    def callers_ok(f, seen=frozenset()):
        cs = t1[u].get(f, {}).get("callers")
        if cs is None:
            return False
        for c in {n(x) for x in cs}:
            if c in fm or c in seen:
                continue
            if c in pos and callers_ok(c, seen | {f}):
                continue
            return False
        return True

    cls = set()
    for f, r in pos.items():
        pats = r["own_patches"] + [p for ps in r["inlined"].values() for p in ps]
        if f in MPTCP and r["lines"] == "INLINED" and set(r["inlined"]) == {"mptcp_schedule_work"}:
            c = "REACH_G"
        elif pats and all(S43503 in p for p in pats):
            c = "OUTSIDE"
        elif f == "ip_vs_ftp_exit":
            c = "EXIT"
        elif callers_ok(f):
            c = "CALLERS"
        else:
            c = "OPEN"
        cls.add(c); detail[(c, f)] += 1
    if not cls and any(r["function"] in ("init_module", "cleanup_module") for r in rows[u]):
        cls.add("INIT")   # the only left-out entries are the module's init/exit aliases (no DIE; cannot be live patched)
    unit_cls[u] = tuple(sorted(cls)) or ("CODEGEN",)
print("units", len(cand))
for k, v in collections.Counter(unit_cls.values()).most_common():
    print(v, k)
print()
for k, v in sorted(detail.items()):
    print(v, k)
json.dump(unit_cls, open("lines-v2/classify78.json", "w"), indent=0, sort_keys=True)
