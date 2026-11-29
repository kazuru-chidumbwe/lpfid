"""For each open fix of the partial-row line results, print the upstream hunks whose changed lines fall inside a
left-out function (by DWARF decl_line ranges in the unit's patched reference objects P), changed lines only.
Run in the build host's S54 directory with PYTHONPATH=/tmp/pyelf-lpfid:  python3 hunks_for.py s54-lines-partial.jsonl [FIXSUBSTR]"""
import collections, glob, json, os, re, sys
from elftools.elf.elffile import ELFFile

rows = [json.loads(l) for l in open(sys.argv[1])]
only = sys.argv[2] if len(sys.argv) > 2 else ""
byfix = collections.defaultdict(lambda: collections.defaultdict(set))
for r in rows:
    if r["lines"] not in ("OWN", "INLINED") or r["function"] in ("init_module", "cleanup_module"):
        continue
    for p in set(r["own_patches"]) | {p for v in r["inlined"].values() for p in v}:
        byfix[re.sub(r"^\d+-", "", p)][r["pkg"]].add(r["function"])


def decls(obj, src):
    out = {}
    e = ELFFile(open(obj, "rb"))
    if not e.has_dwarf_info():
        return out
    d = e.get_dwarf_info()
    for cu in d.iter_CUs():
        lp = d.line_program_for_CU(cu)
        files = {}
        if lp:
            for i, fe in enumerate(lp["file_entry"]):
                files[i if lp["version"] >= 5 else i + 1] = fe.name.decode()
        for die in cu.iter_DIEs():
            a = die.attributes
            if die.tag == "DW_TAG_subprogram" and "DW_AT_name" in a and "DW_AT_decl_line" in a and "DW_AT_decl_file" in a:
                if os.path.basename(files.get(a["DW_AT_decl_file"].value, "")) == os.path.basename(src):
                    out[a["DW_AT_name"].value.decode()] = a["DW_AT_decl_line"].value
    return out


for fix, us in sorted(byfix.items()):
    if only and only not in fix:
        continue
    unit = sorted(us)[-1]
    fns = set().union(*us.values())
    pf = [p for p in glob.glob(f"out/{unit}/patches/*.patch") if p.endswith(fix)]
    print("=" * 100); print(f"FIX {fix} units={len(us)} left-out={sorted(fns)}")
    if not pf:
        print("  no patch file"); continue
    cur, n, hunk, out = None, 0, [], []
    lines = open(pf[0], errors="replace").read().splitlines()
    owners = {}
    for line in lines + ["@@ -0 +0 @@"]:
        if line.startswith("+++ "):
            cur = line[4:].strip(); cur = cur[2:] if cur.startswith("b/") else cur
            if cur not in owners and cur.endswith(".c"):
                obj = f"out/{unit}/all/P/{cur[:-2]}.o"
                owners[cur] = sorted(decls(obj, cur).items(), key=lambda kv: kv[1]) if os.path.exists(obj) else []
            continue
        m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)", line)
        if m or line.startswith("diff "):
            if hunk:
                out.append(hunk)
            hunk = [] if not m else [(cur, None, line)]
            n = int(m.group(1)) if m else 0
            continue
        if not hunk or cur is None:
            continue
        if line.startswith("+"):
            hunk.append((cur, n, line)); n += 1
        elif line.startswith("-"):
            hunk.append((cur, n, line))
        elif line.startswith(" "):
            n += 1
    for h in out:
        src = h[0][0]
        own = owners.get(src, [])
        sel = []
        for (s, ln, txt) in h[1:]:
            o = None
            for nm, dl in own:
                if dl <= ln:
                    o = nm
                else:
                    break
            if o in fns:
                sel.append(f"    [{o}] {txt[:150]}")
        if sel:
            print(f"  {src}: {h[0][2][:90]}")
            print("\n".join(sel[:14]))
