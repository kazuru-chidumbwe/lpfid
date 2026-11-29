#!/usr/bin/env python3
"""S54 true changed lines (28 Nov 2026). SUSE's backported fix patches keep the upstream hunk line numbers, and patch(1)
applies them to the SUSE tree with an offset, so the @@ numbers are not line numbers of the reference tree. This tool
applies a unit's fix patches one at a time (the order s54_one.sh used: sorted file names) to copies of the files they
touch, taken from the unit's O tree, records the lines each patch changes (diff -U0 of the step), and maps them into
the numbering of the final patched files P (the sources of the P objects whose DWARF decl_line the line step reads).
usage: truelines.py TREE OUTDIR_OF_UNIT RESULT.json  ->  RESULT.json {patch: {file: [P line, ...]}}, status on stdout"""
import glob, json, os, re, shutil, subprocess, sys, tempfile

tree, out, dest = sys.argv[1], sys.argv[2], sys.argv[3]
patches = sorted(glob.glob(os.path.join(out, "patches", "*.patch")))
files = set()
for p in patches:
    for line in open(p, errors="replace"):
        m = re.match(r"^(\+\+\+ b|--- a)/(\S+)", line)
        if m:
            files.add(m.group(2))


def hunks(a, b):
    """diff -U0 a b -> list of (a_start, a_len, b_start, b_len)."""
    r = subprocess.run(["diff", "-U0", a, b], stdout=subprocess.PIPE, universal_newlines=True, errors="replace").stdout
    hs = []
    for line in r.splitlines():
        m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
        if m:
            hs.append((int(m.group(1)), int(m.group(2) or 1), int(m.group(3)), int(m.group(4) or 1)))
    return hs


def changed(a, b):
    """lines of b changed by a -> b; a removal-only hunk is placed at the next line of b (as the original tool did)."""
    s = set()
    for a0, al, b0, bl in hunks(a, b):
        if bl == 0:
            s.add(b0 + 1)
        else:
            s.update(range(b0, b0 + bl))
    return s


def mapper(a, b):
    """line of a -> line of b, through the unchanged regions of diff -U0 a b; a line inside a changed region maps
    to the start of that region in b."""
    hs = hunks(a, b)

    def f(n):
        off = 0
        for a0, al, b0, bl in hs:
            a_next = a0 + al if al else a0 + 1          # first line of a after the hunk
            b_next = b0 + bl if bl else b0 + 1          # the line of b it becomes
            if n < (a0 if al else a0 + 1):
                break
            if al and n < a0 + al:
                return b0 if bl else b0 + 1
            off = b_next - a_next
        return n + off
    return f


with tempfile.TemporaryDirectory() as td:
    cur = os.path.join(td, "cur")
    for f in files:
        src = os.path.join(tree, f)
        if os.path.exists(src):
            os.makedirs(os.path.dirname(os.path.join(cur, f)), exist_ok=True)
            shutil.copy(src, os.path.join(cur, f))
    os.makedirs(cur, exist_ok=True)
    steps = []
    for k, p in enumerate(patches):
        prev = os.path.join(td, f"s{k}")
        shutil.copytree(cur, prev)
        r = subprocess.run(["patch", "-p1", "--no-backup-if-mismatch", "-s", "-i", p], cwd=cur,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        if r.returncode:
            print(json.dumps({"out": out, "status": "PATCH_FAIL", "patch": os.path.basename(p), "msg": r.stdout[-300:]}))
            sys.exit(0)
        snap = os.path.join(td, f"p{k}")
        shutil.copytree(cur, snap)
        steps.append((os.path.basename(p), prev, snap))
    res = {}
    for name, prev, snap in steps:
        for f in sorted(files):
            if not f.endswith(".c"):
                continue
            a, b, fin = os.path.join(prev, f), os.path.join(snap, f), os.path.join(cur, f)
            if not os.path.exists(b) or not os.path.exists(fin):
                continue
            if not os.path.exists(a):
                a = os.devnull
            ls = changed(a, b)
            if not ls:
                continue
            mp = mapper(b, fin)
            res.setdefault(name, {})[f] = sorted({mp(n) for n in ls})
    json.dump(res, open(dest, "w"), sort_keys=True)
    print(json.dumps({"out": out, "status": "OK", "patches": len(patches), "c_files": len({f for v in res.values() for f in v})}))
