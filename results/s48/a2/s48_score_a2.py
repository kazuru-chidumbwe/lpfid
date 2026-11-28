#!/usr/bin/env python3
"""S48 scorer for one package directory built by an s48 recipe. JSON lines on stdout, one per module.

usage: s48_score.py <pkg_out_dir> <ref_root> [--pair amzn|single]
  amzn:   one module per patch, livepatch-<patch with . as ->.ko; reference objects under <ref_root>/<patch>/
  single: one (cumulative) module for every patch of the package; reference objects under <ref_root>/
Controls: C1 (the C1 object equals its O object), C2 (P equals the reference object in every replaced function,
matched by object basename), C3 (Amazon: F_delta on P against kpatch-build's "changed function" log lines, from
<ref_root>/../kpatch-<patch>.log), C4 (one replaced function dropped from F_M must come back MISSING).
"""
import importlib.util, json, os, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("scope_diff_a2", HERE / "scope_diff_a2.py")
sd = importlib.util.module_from_spec(spec); spec.loader.exec_module(sd)
PY = sys.executable


def run(ko, D, patches, drop=None):
    cmd = [PY, str(HERE / "scope_diff_a2.py"), "--module", str(ko), "--orig", str(D / "O"), "--lines", str(D / "L"),
           "--patched", str(D / "P"), "--patch", *map(str, patches)]
    if drop:
        cmd += ["--drop", drop]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    try:
        return json.loads(p.stdout)
    except Exception:
        return {"error": (p.stderr or p.stdout)[-500:]}


def c2(D, ref_dir, names):
    """Per replaced function: equal content in P and in the reference object of the same basename."""
    refs = {}
    for r in Path(ref_dir).rglob("*.o"):
        refs.setdefault(r.name, r)
    res = {"equal": 0, "differ": [], "no_ref": []}
    for po in (D / "P").rglob("*.o"):
        ro = refs.get(po.name)
        p = sd.Obj(str(po)); fp, _ = p.table("STT_FUNC")
        if ro is None:
            res["no_ref"] += sorted(set(fp) & names); continue
        fr, _ = sd.Obj(str(ro)).table("STT_FUNC")
        for k in sorted(set(fp) & names):
            if k not in fr:
                res["no_ref"].append(k)
            elif fp[k] == fr[k]:
                res["equal"] += 1
            else:
                res["differ"].append(k)
    return res


def c3(ko, D, patches, log):
    """F_delta on P (not L) against the "changed function" lines of kpatch-build's log of the reference build."""
    kp = set()
    for line in open(log, errors="replace"):
        if ": changed function: " in line:
            kp.add(sd.norm(line.split(": changed function: ", 1)[1].strip()))
    cmd = [PY, str(HERE / "scope_diff_a2.py"), "--module", str(ko), "--orig", str(D / "O"), "--lines", str(D / "P"),
           "--patch", *map(str, patches)]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    try:
        ours = set(json.loads(p.stdout)["f_delta"])
    except Exception:
        return {"error": (p.stderr or p.stdout)[-300:]}
    return {"agree": len(ours & kp), "only_ours": sorted(ours - kp), "only_kpatch": sorted(kp - ours)}


def c1(pkg):
    out = {"equal": 0, "differ": []}
    for c in (pkg / "C1").rglob("*.o") if (pkg / "C1").exists() else []:
        rel = c.relative_to(pkg / "C1")
        o = next((d / "O" / rel for d in pkg.iterdir() if (d / "O" / rel).exists()), None)
        if o is None:
            continue
        a, _ = sd.Obj(str(c)).table("STT_FUNC"); b, _ = sd.Obj(str(o)).table("STT_FUNC")
        if a == b:
            out["equal"] += 1
        else:
            out["differ"].append(str(rel))
    return out


def main():
    pkg, ref_root = Path(sys.argv[1]), Path(sys.argv[2])
    mode = sys.argv[4] if len(sys.argv) > 4 and sys.argv[3] == "--pair" else "amzn"
    ctl1 = c1(pkg)
    units = []
    if mode == "amzn":
        for D in sorted(d for d in pkg.iterdir() if d.is_dir() and (d / "O").exists()):
            ko = pkg / "ko" / ("livepatch-" + D.name.replace(".", "-") + ".ko")
            units.append((ko, D, [D / (D.name + ".patch")], ref_root / D.name))
    else:
        D = pkg / "all"
        units.append((next((pkg / "ko").glob("*.ko")), D, sorted((pkg / "patches").glob("*.patch")), ref_root))
    for ko, D, patches, rdir in units:
        rec = {"pkg": pkg.name, "unit": D.name, "ko": ko.name}
        if not ko.exists():
            rec["verdict"] = "NO_MODULE"; print(json.dumps(rec)); continue
        if (D / "status").exists():
            rec["verdict"] = "REFBUILD_FAIL"; rec["why"] = open(D / "status").read().split()
            print(json.dumps(rec)); continue
        if (D / "touched.txt").exists() and any(l.startswith("HEADER_GLOBAL") for l in open(D / "touched.txt")):
            rec["header_global"] = [l.split()[1] for l in open(D / "touched.txt") if l.startswith("HEADER_GLOBAL")]
        r = run(ko, D, patches)
        rec.update(r)
        if "error" not in r and r.get("unpaired_objects"):
            rec["verdict"] = "REFBUILD_FAIL"; rec["why"] = ["objects not built: " + " ".join(r["unpaired_objects"])]
        elif "error" not in r:
            if rec.get("header_global"):
                rec["verdict_full"] = rec["verdict"]; rec["verdict"] = "PARTIAL_HEADER"
            names = set(r["f_m"])
            rec["C2"] = c2(D, rdir, names) if rdir.exists() else "no reference dir"
            log = ref_root.parent / f"kpatch-{D.name}.log"
            if mode == "amzn" and log.exists():
                rec["C3"] = c3(ko, D, patches, log)
            if names:
                drop = sorted(names & set(r["f_delta"])) or sorted(names)
                r4 = run(ko, D, patches, drop=drop[0])
                rec["C4"] = {"dropped": drop[0], "reported_missing":
                             any(m["function"] == drop[0] for m in r4.get("missing", [])),
                             "in_f_delta": drop[0] in r["f_delta"]}
        rec["C1"] = ctl1
        print(json.dumps(rec), flush=True)


if __name__ == "__main__":
    main()
