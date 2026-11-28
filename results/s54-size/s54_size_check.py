#!/usr/bin/env python3
"""S54 step 3.2 (internal/RESCORE-PIPELINE-2026-11-27.md): the S54 reference objects against SUSE's shipped kernel.

For every S54 unit whose reference build produced objects (out/<U>/all/O), grouped by (kernel release, object) so a
shared object is read once: each function of the reference object (FUNC, size > 0; a `.cold` part is added to its
function; `__pfx_`/`__cfi_` padding symbols left out) is looked up by name in the shipped kernel-default package of
the same release, in vmlinux's symbol table and, if not there, in the modules under the object's directory. Per
function: EQUAL (same size), DIFFER (both sizes kept), ABSENT (no function of that name in the shipped binary: the
shipped build inlined it or never built it), AMBIGUOUS (more than one shipped function of that name). Packages come
from the SCC repositories by exact file name (sha256 checked against the repository metadata by s54_get_pkg.py).

    python3 s54_size_check.py S54_DIR WORK_DIR > size-check.jsonl     (summary on stderr)
"""
import collections
import glob
import gzip
import json
import os
import re
import subprocess
import sys

from elftools.elf.elffile import ELFFile

S54, WD = sys.argv[1], sys.argv[2]
HOME = os.path.expanduser("~")
REPOS = {"150600": ["SLE-Module-Basesystem15-SP6-Pool", "SLE-Module-Basesystem15-SP6-Updates"],
         "150700": ["SLE-Module-Basesystem15-SP7-Pool", "SLE-Module-Basesystem15-SP7-Updates"]}
log = lambda *a: print(*a, file=sys.stderr, flush=True)


def funcs(path):
    """name -> total size (function plus its .cold part); names seen twice are marked with size None."""
    out, seen = {}, collections.Counter()
    with open(path, "rb") as fh:
        st = ELFFile(fh).get_section_by_name(".symtab")
        if st is None:
            return out
        for s in st.iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or s["st_size"] == 0 or not s.name:
                continue
            if s.name.startswith(("__pfx_", "__cfi_")):
                continue
            n = s.name[:-5] if s.name.endswith(".cold") else s.name
            if not s.name.endswith(".cold"):
                seen[n] += 1
            out[n] = out.get(n, 0) + s["st_size"]
    for n, c in seen.items():
        if c > 1:
            out[n] = None
    return out


# ---- units and their releases ----
units = collections.defaultdict(list)  # release -> [(unit, [objects])]
for meta in sorted(glob.glob(os.path.join(S54, "out", "*", "meta.txt"))):
    u = os.path.basename(os.path.dirname(meta))
    m = dict(l.rstrip("\n").split(" ", 1) for l in open(meta) if " " in l)
    rel = m.get("release", "").replace("6.4.0-", "")
    od = os.path.join(S54, "out", u, "all", "O")
    objs = sorted(os.path.relpath(p, od) for p in glob.glob(os.path.join(od, "**", "*.o"), recursive=True))
    if rel and objs:
        units[rel].append((u, objs))
log(f"releases with reference objects: {len(units)}; units: {sum(len(v) for v in units.values())}")

# ---- package index ----
index = {}
for sp, repos in REPOS.items():
    for repo in repos:
        p = os.path.join(HOME, "s54", f"pkgs-{repo}.json")
        if not os.path.exists(p):
            continue
        for r in json.load(open(p)):
            f = r["loc"].split("/")[-1]
            mm = re.match(r"kernel-default-6\.4\.0-(\d+\.\d+(?:\.\d+)?)\.\d+\.x86_64\.rpm$", f)
            if mm:
                index[mm.group(1)] = (repo, f, r["sha256"])

summary = collections.Counter()
per_rel = {}
ONLY = os.environ.get("ONLY")  # one release, for a test
for rel in sorted(units, key=lambda r: [int(x) for x in re.findall(r"\d+", r)]):
    if ONLY and rel != ONLY:
        continue
    if rel not in index:
        log(f"{rel}: no kernel-default package in the harvested repository lists")
        for u, objs in units[rel]:
            print(json.dumps({"release": rel, "unit": u, "status": "NO_PACKAGE"}))
        summary["release_no_package"] += 1
        continue
    repo, rpm, sha = index[rel]
    got = subprocess.run([sys.executable, os.path.join(HOME, "s54", "s54_get_pkg.py"), repo, rpm],
                         capture_output=True, text=True).stdout.strip().splitlines()
    path = got[-1] if got else ""
    if not path.endswith(".rpm") or not os.path.exists(path):
        log(f"{rel}: download failed: {got}")
        summary["release_download_failed"] += 1
        continue
    x = os.path.join(WD, "x", rel)
    os.makedirs(x, exist_ok=True)
    def ancestors(d):  # a module may be built from objects in subdirectories (kvm.ko from arch/x86/kvm/mmu/*.o)
        out = []
        while d:
            out.append(d)
            d = os.path.dirname(d)
        return out
    dirs = sorted({a for _, objs in units[rel] for o in objs for a in ancestors(os.path.dirname(o))})
    pats = ["./boot/vmlinux-*"] + [f"./lib/modules/*/kernel/{d}/*.ko*" for d in dirs]
    subprocess.run(f"rpm2cpio '{path}' | (cd '{x}' && cpio -idm {' '.join(repr(p) for p in pats)} 2>/dev/null)",
                   shell=True)
    vgz = glob.glob(os.path.join(x, "boot", "vmlinux-*.gz"))
    if not vgz:
        log(f"{rel}: no vmlinux in the package")
        summary["release_no_vmlinux"] += 1
        continue
    vml = vgz[0][:-3]
    if not os.path.exists(vml):
        with gzip.open(vgz[0]) as a, open(vml, "wb") as b:
            b.write(a.read())
    vf = funcs(vml)
    modcache = {}

    def mod_funcs(d):
        if d not in modcache:
            fs = collections.defaultdict(list)
            for ko in glob.glob(os.path.join(x, "lib", "modules", "*", "kernel", d, "*.ko*")):
                if ko.endswith(".ko") and os.path.exists(ko + ".zst"):
                    continue
                p = ko
                if ko.endswith(".zst"):
                    p = ko[:-4]
                    if not os.path.exists(p):
                        subprocess.run(["zstd", "-q", "-d", "-f", ko, "-o", p])
                elif ko.endswith(".xz"):
                    p = ko[:-3]
                    if not os.path.exists(p):
                        subprocess.run(f"xz -dc '{ko}' > '{p}'", shell=True)
                if p.endswith(".ko"):
                    for n, sz in funcs(p).items():
                        fs[n].append((os.path.basename(p), sz))
            modcache[d] = fs
        return modcache[d]

    done = set()
    rc = collections.Counter()
    for u, objs in units[rel]:
        for o in objs:
            if o in done:
                continue
            done.add(o)
            rf = funcs(os.path.join(S54, "out", u, "all", "O", o))
            rows = []
            for n, sz in sorted(rf.items()):
                if sz is None:
                    rows.append((n, None, None, "AMBIGUOUS", "ref"))
                    continue
                where, ssz = "vmlinux", vf.get(n, "missing")
                if ssz == "missing":
                    hits = []
                    for a in ancestors(os.path.dirname(o)):  # nearest directory with a module holding n
                        hits = mod_funcs(a).get(n, [])
                        if hits:
                            break
                    if len(hits) == 1:
                        where, ssz = hits[0]
                    elif len(hits) > 1:
                        rows.append((n, sz, [h[1] for h in hits], "AMBIGUOUS", "modules")); continue
                    else:
                        rows.append((n, sz, None, "ABSENT", "-")); continue
                if ssz is None:
                    rows.append((n, sz, None, "AMBIGUOUS", where)); continue
                rows.append((n, sz, ssz, "EQUAL" if ssz == sz else "DIFFER", where))
            c = collections.Counter(r[3] for r in rows)
            rc.update(c)
            print(json.dumps({"release": rel, "unit": u, "object": o, "package": rpm, "sha256": sha,
                              "counts": dict(c),
                              "differ": [[r[0], r[1], r[2], r[4], r[2] - r[1]] for r in rows if r[3] == "DIFFER"],
                              "absent": [[r[0], r[1]] for r in rows if r[3] == "ABSENT"],
                              "ambiguous": [r[0] for r in rows if r[3] == "AMBIGUOUS"]}), flush=True)
    per_rel[rel] = dict(rc)
    summary.update(rc)
    log(f"{rel}: objects {len(done)}; {dict(rc)}")
    subprocess.run(["rm", "-rf", x])
log("TOTAL " + json.dumps(dict(summary)))
json.dump({"total": dict(summary), "per_release": per_rel}, open(os.path.join(WD, "size-check-summary.json"), "w"), indent=1)
