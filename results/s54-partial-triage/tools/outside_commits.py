#!/usr/bin/env python3
"""List the commits behind the 'outside the claimed fix' reason (classify78.py / classify_partial.py): for every
left-out function whose changed lines come only from such commits, the commit (Git-commit, Subject, References of
the unit's patch file) and the number of units. Run in the build host's S54 directory; tab-separated output."""
import collections, glob, json, os, re

SUF = re.compile(r"(\.(isra|constprop|part|cold|llvm)(\.N|\.\d+)?)+$")
n = lambda s: SUF.sub("", s)
OUT = ("net-skbuff-propagate-shared-frag-marker", "af_unix-", "tls-fix-lockless-read-of-strp-msg_ready",
       "eventpoll-", "epoll-annotate")
EP_FIX = "eventpoll-fix-ep_remove-struct-eventpoll-struct-file"


def outside(p):
    if EP_FIX in p or "Fix-garbage-collector" in p:
        return False
    return any(k in p for k in OUT)


def header(path):
    h = {}
    for line in open(path, errors="replace"):
        if line.startswith("---"):
            break
        for k in ("Git-commit", "Subject", "References", "Patch-mainline"):
            if line.startswith(k + ":") and k not in h:
                h[k] = line.split(":", 1)[1].strip()
    return h


agg = collections.defaultdict(lambda: {"units": set(), "functions": set()})
for fn in ("lines-v2/s54-lines-v2-cand.jsonl", "lines-v2/s54-lines-v2-partial.jsonl"):
    for l in open(fn):
        r = json.loads(l)
        if r["lines"] not in ("OWN", "INLINED"):
            continue
        pats = set(r["own_patches"]) | {p for ps in r["inlined"].values() for p in ps}
        if not pats or not all(outside(p) for p in pats):
            continue
        for p in pats:
            key = re.sub(r"^\d+-", "", p)
            agg[key]["units"].add(r["pkg"])
            agg[key]["functions"].add(n(r["function"]))
            agg[key].setdefault("path", f"out/{r['pkg']}/patches/{p}")
print("\t".join(["patch", "git_commit", "subject", "references", "units", "left_out_functions"]))
for key, a in sorted(agg.items(), key=lambda kv: -len(kv[1]["units"])):
    h = header(a["path"])
    print("\t".join([key, h.get("Git-commit", "")[:12], h.get("Subject", ""), h.get("References", ""),
                     str(len(a["units"])), ",".join(sorted(a["functions"]))]))
