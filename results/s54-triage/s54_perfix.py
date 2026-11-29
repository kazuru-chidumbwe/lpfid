#!/usr/bin/env python3
"""S54 triage, per open fix: for one representative unit of each fix patch that leaves a changed function out
(s54-lines.jsonl), map the patch to its bsc number (out/<unit>/patchfix.tsv), unpack the unit's livepatch source and
print: the functions the upstream patch changes (hunk context), SUSE's bsc directory, the klpp_ functions it defines,
its header comment, and every comment line that explains a choice (inlined, not patched, callers, unaffected).
Run in the build host's S54 directory:  python3 s54_perfix.py s54-lines.jsonl"""
import collections, csv, glob, json, os, re, subprocess, sys, tempfile

units = {}
for f in ("~/s54/dbgsrc-units-15.6.jsonl", "~/s54/dbgsrc-units-15.7.jsonl"):
    for l in open(os.path.expanduser(f)):
        if l.strip():
            r = json.loads(l); units[r["unit"]] = r
rows = [json.loads(l) for l in open(sys.argv[1])]
byfix = collections.defaultdict(lambda: collections.defaultdict(set))   # fix name -> unit -> open functions
for r in rows:
    if r["lines"] == "NO_FIX_LINE" or r["function"] in ("init_module", "cleanup_module"):
        continue
    pats = set(r["own_patches"]) | {p for v in r["inlined"].values() for p in v}
    for p in pats:
        byfix[re.sub(r"^\d+-", "", p)][r["pkg"]].add(r["function"])
for fix, us in sorted(byfix.items()):
    unit = sorted(us)[-1]
    fns = sorted(set().union(*us.values()))
    print("=" * 110); print(f"FIX {fix}\n  units {len(us)}; open functions {fns}; representative {unit}")
    pf = os.path.join("out", unit, "patchfix.tsv")
    rowsp = list(csv.reader(open(pf), delimiter="\t")) if os.path.exists(pf) else []
    bscs = sorted({c for row in rowsp for c in row if re.fullmatch(r"\d{7}", c) and any(fix[:40] in x for x in row)})
    patch = [p for p in glob.glob(f"out/{unit}/patches/*.patch") if p.endswith(fix)]
    if patch:
        t = open(patch[0], errors="replace").read()
        print("  upstream hunks in:", sorted(set(re.findall(r"^@@ [^@]+ @@ ?(?:static )?(?:inline )?[\w\s\*]*?(\w+)\(", t, re.M))))
        ref = re.findall(r"^(?:References|Patch-mainline|Git-commit):.*$", t, re.M)
        print("  patch header:", ref[:4])
    print("  patchfix rows:", [r for r in rowsp if any(fix[:40] in x for x in r)][:2])
    u = units.get(unit)
    if not u:
        print("  no debugsource"); continue
    with tempfile.TemporaryDirectory() as td:
        subprocess.run(f"rpm2cpio '{os.path.expanduser('~/s54/src/' + u['debugsource'])}' | cpio -idm --quiet",
                       shell=True, cwd=td, check=True)
        for b in bscs:
            fl = [os.path.join(dp, n) for dp, _, ns in os.walk(td) for n in ns if f"bsc{b}" in dp and n.endswith((".c", ".h"))]
            text = "".join(open(f, errors="replace").read() for f in fl)
            klpp = sorted(set(re.findall(r"\bklpp_(\w+)\s*\(", text)))
            head = re.search(r"/\*(.*?)\*/", text, re.S)
            notes = sorted({" ".join(l.split()) for l in re.findall(r"/\*.*?\*/|//[^\n]*", text, re.S)
                            if re.search(r"inline|not (be )?patch|caller|unaffected|no need|only|instead|klp-ccp", l, re.I)})[:8]
            print(f"  SUSE bsc{b}: files {[os.path.basename(f) for f in fl]}")
            print(f"    klpp: {klpp}")
            print(f"    header: {' '.join(head.group(1).split())[:500] if head else ''}")
            for n in notes:
                print(f"    note: {n[:220]}")
        if not bscs:
            print("  (no bsc number mapped for this patch)")
