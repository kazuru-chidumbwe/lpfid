#!/usr/bin/env python3
"""S54 triage, SUSE livepatch source step (protocol T-ADAPT / T-SPLIT). For every unit with a left-out function that
holds or inlines a changed line (s54-lines.jsonl, lines != NO_FIX_LINE), unpack the unit's livepatch debugsource
package and report, per open function f: the livepatch directories (bscNNNNNNN/) whose sources mention f, the klpp_
functions each such directory defines, whether klpp_f itself is defined, and the directory's header comment (first
comment block, which names the CVE, bsc and the upstream commit). Read-only. Run in the build host's S54 directory:
    python3 s54_lpsource.py s54-lines.jsonl > s54-lpsource.jsonl"""
import collections, json, os, re, subprocess, sys, tempfile

units = {json.loads(l)["unit"]: json.loads(l) for f in ("../../../s54/dbgsrc-units-15.6.jsonl",
                                                          "../../../s54/dbgsrc-units-15.7.jsonl")
         for l in open(os.path.expanduser(f.replace("../../../", "~/"))) if l.strip()}
SRC = os.path.expanduser("~/s54/src")
rows = [json.loads(l) for l in open(sys.argv[1])]
open_f = collections.defaultdict(set)
for r in rows:
    if r["lines"] != "NO_FIX_LINE" and r["function"] not in ("init_module", "cleanup_module"):
        open_f[r["pkg"]].add(r["function"])

for pkg, fs in sorted(open_f.items()):
    u = units.get(pkg)
    out = {"pkg": pkg, "debugsource": u and u["debugsource"], "functions": {}}
    if not u or not os.path.exists(os.path.join(SRC, u["debugsource"])):
        out["error"] = "no debugsource"
        print(json.dumps(out)); continue
    with tempfile.TemporaryDirectory() as td:
        subprocess.run(f"rpm2cpio '{os.path.join(SRC, u['debugsource'])}' | cpio -idm --quiet", shell=True, cwd=td,
                       check=True)
        files = [os.path.join(dp, n) for dp, _, ns in os.walk(td) for n in ns if n.endswith((".c", ".h"))]
        bydir = collections.defaultdict(list)
        for f in files:
            m = re.search(r"/(bsc\d+)/", f)
            if m:
                bydir[m.group(1)].append(f)
        for fn in sorted(fs):
            hits = {}
            for d, fl in bydir.items():
                text = "".join(open(f, errors="replace").read() for f in fl)
                if re.search(r"\b" + re.escape(fn) + r"\b", text):
                    klpp = sorted(set(re.findall(r"\bklpp_(\w+)\s*\(", text)))
                    head = re.search(r"/\*(.*?)\*/", text, re.S)
                    hits[d] = {"klpp": klpp, "defines_klpp_f": fn in klpp,
                               "header": " ".join(head.group(1).split())[:600] if head else ""}
            out["functions"][fn] = hits
    print(json.dumps(out), flush=True)
