"""S54 partial rows, shipped-kernel check (28 Nov 2026). For a left-out function f whose reference build is changed
only because it inlines a changed function g, the running kernel reaches the fix if the shipped f calls g out of
line and the livepatch replaces g. usage (in one extracted kernel dir, binutils present):
    python3 shipped_calls.py KERNEL SPEC.json IMAGE [IMAGE ...]   -> one JSON line per (kernel, f)
Per f: the image holding f, f's symbols (clones included), every direct call or jump target of f and its clones whose
name starts with a target g (clones such as g.part.N count as g), and the out-of-line callers of each g."""
import collections, json, re, subprocess, sys

kernel, spec = sys.argv[1], json.load(open(sys.argv[2]))[sys.argv[1]]
CLONE = re.compile(r"\.(isra|constprop|part|cold|lto_priv)\.\d+$|\.cold$")
base = lambda n: CLONE.sub("", CLONE.sub("", n))
images = {}
for im in sys.argv[3:]:
    syms = collections.defaultdict(list)
    for l in subprocess.run(["nm", "--defined-only", im], stdout=subprocess.PIPE, universal_newlines=True).stdout.splitlines():
        p = l.split()
        if len(p) == 3 and p[1] in "tTwW":
            syms[base(p[2])].append(p[2])
    images[im] = syms
need = {f for f in spec} | {g for gs in spec.values() for g in gs}
calls = {}
for im, syms in images.items():
    if not need & set(syms):
        continue
    cur, c = None, collections.defaultdict(collections.Counter)
    # -dr: in a module, a call to another function is an unresolved PLT32/PC32 relocation (counted as a reference);
    # in vmlinux, calls are resolved and there are no relocation lines.
    out = subprocess.run(["objdump", "-dr", "--no-show-raw-insn", im], stdout=subprocess.PIPE, universal_newlines=True).stdout
    for line in out.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
        if m:
            cur = m.group(1); continue
        m = re.search(r"\s(call|jmp)\w*\s+[0-9a-f]+ <([^+>]+)(\+0x[0-9a-f]+)?>", line)
        if cur and m and not m.group(3):
            c[cur][m.group(2)] += 1
        m = re.search(r"\sR_X86_64_(PLT32|PC32)\s+([^\s+-]+)", line)
        if cur and m and m.group(2) != cur:
            c[cur][m.group(2)] += 1
    calls[im] = c
for f, gs in sorted(spec.items()):
    rec = {"kernel": kernel, "function": f, "targets": gs}
    hold = [im for im, s in images.items() if f in s]
    if not hold:
        rec["v"] = "F_ABSENT"; print(json.dumps(rec)); continue
    im = hold[0]; rec["image"] = im.split("/")[-1]; rec["f_syms"] = images[im][f]
    c = calls.get(im, {})
    tgt = {}
    for g in gs:
        n = sum(cnt for fs in images[im][f] for callee, cnt in c.get(fs, {}).items() if base(callee) == g)
        tgt[g] = {"calls_from_f": n, "g_syms": images[im].get(g, []),
                  "g_callers": sorted({base(x) for x, cs in c.items() if any(base(k) == g for k in cs)})}
    rec["t"] = tgt
    print(json.dumps(rec))
