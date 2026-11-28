#!/usr/bin/env python3
"""S50 Part R tier 2 (internal/S50-PREREG-2026-11-15.md + addendum 16 Nov): modules built with defective kpatch.

Set: every rev/pair commit whose tier-1 summary (~/s50/replay/summary.json) has DIFF fixes (at most 3, seeded
random.Random(int(sha256("tier2:" + commit)[:8], 16))), pairs only when c^ is v0.9.7 or later; plus the tier-2
commits that change kpatch-build itself (fe45029): a seeded draw of 5 panel fixes, first 3 that build.
Build: s12build.build (unchanged) with kver s50-<tool> = a bin/ dir whose kpatch-build is the defective tree's own
script, so its create-diff-object, create-klp-module and kmod sources are used. Worker 0 (panel finished first).
Score, defective module vs the v0.9.11 module of the same fix (S12 results): scope check (frozen S49 A2 scorer with
the fix's S49 O/L/P), binding check (oracle v2.1), stale-binding check, and a load check of the defective module.
Detected = a check reports something on the defective module that it does not report on the v0.9.11 module.
Detached (after PANEL-DONE and REPLAY-DONE): setsid nohup /opt/atlas/venvs/lpfid-oracle-v11/bin/python
  ~/s50/bin/s50_tier2.py > ~/s50/tier2/run.out 2>&1 &      Writes ~/s50/tier2/{rows.jsonl,STATUS,TIER2-DONE}.
"""
import hashlib, importlib.util, json, os, random, subprocess, sys, time
from pathlib import Path

H = Path.home() / "s50"; T = H / "tier2"; T.mkdir(parents=True, exist_ok=True)
S12 = Path("/opt/atlas/s12"); S49 = Path.home() / "s49"; KP = Path("/opt/atlas/tools/kp")
PY = "/opt/atlas/venvs/lpfid-oracle-v11/bin/python"
PAIR_MIN_DATE = "2022-09-26"   # v0.9.7
sys.path.insert(0, str(H / "bin"))
import s50_dropentry as D        # noqa: E402  (oracle, load_check, sc, sd, TREE)
D.W = T
for d in ("work", "logs"):
    (T / d).mkdir(exist_ok=True)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


B = load("s12build", S12 / "s12build.py")


def st(msg):
    with open(T / "STATUS", "a") as f:
        f.write(f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] {msg}\n")


B.log = st
os.environ["S12_RESULTS"] = str(T / "kpatch")


def commit_date(c):
    return subprocess.run(["git", "-C", str(H / "kpatch-git"), "log", "-1", "--format=%cs", c + "^"],
                          capture_output=True, text=True).stdout.strip()


def stale(ko):
    lst = T / "work" / (ko.name + ".lst"); lst.write_text(str(ko) + "\n")
    p = subprocess.run([PY, str(S49 / "bin/stale_bind.py"), str(lst)], capture_output=True, text=True, timeout=3600)
    try:
        s = json.loads(p.stdout.splitlines()[0])
        fm, _, _ = D.sd.module_funcs(str(ko))
        return sorted(f'{x["name"]}@{x["offset"]}' for x in s.get("stale", []) if D.sd.norm(x["name"]) not in fm)
    except Exception as e:  # noqa: BLE001
        return ["ERROR " + repr(e)[:80]]


def score(ko, b, cve):
    Dd = S49 / "out" / b / cve
    r = D.sc.run(Path(ko), Dd, [Dd / "fix.patch"])
    md = Path(ko).parent.parent
    bv, bd = D.oracle(Path(ko), md, D.TREE[b])
    return {"scope_missing": sorted(m["function"] for m in r.get("missing", [])) if "error" not in r else "ERROR",
            "scope_extra": sorted(r.get("extra", [])) if "error" not in r else None,
            "binding": bv, "binding_divergent": bd, "stale": stale(Path(ko)),
            "sha256": hashlib.sha256(open(ko, "rb").read()).hexdigest()}


def main():
    (T / "pid").write_text(str(os.getpid()))
    summ = json.loads((H / "replay/summary.json").read_text())
    panel = sorted(str(p.parent.relative_to(H / "panel/kpatch/v0.9.11-gcc-13"))
                   for p in (H / "panel/kpatch/v0.9.11-gcc-13").glob("*/*/kept"))
    plan = []
    for c, v in summ["commits"].items():
        if v["kind"] == "g4" or not v["diff_fixes"]:
            continue
        if v["kind"] == "pair" and commit_date(c) < PAIR_MIN_DATE:
            st(f"{c}: DIFF on {len(v['diff_fixes'])} fixes, c^ predates v0.9.7, manifest only"); continue
        fx = list(v["diff_fixes"]); random.Random(int(hashlib.sha256(("tier2:" + c).encode()).hexdigest()[:8], 16)).shuffle(fx)
        plan += [(c, v["tool"], f, 3) for f in fx[:3]]
    for c in ("fe45029",):
        fx = list(panel); random.Random(int(hashlib.sha256(("tier2:" + c).encode()).hexdigest()[:8], 16)).shuffle(fx)
        plan += [(c, "rev-" + c, f, 3) for f in fx[:5]]
    st(f"start: {len(plan)} builds planned: " + ", ".join(sorted({p[0] for p in plan})))
    done = {(r["commit"], r["fix"]) for r in map(json.loads, open(T / "rows.jsonl"))} if (T / "rows.jsonl").exists() else set()
    built = {}
    for c, tool, fx, cap in plan:
        if (c, fx) in done or built.get(c, 0) >= cap:
            continue
        b, cve = fx.split("/")
        tree = H / "trees" / (tool.replace("/parent", "-parent").replace("/", "-"))
        kver = "s50-" + tool.replace("/", "-")
        (KP / kver / "bin").mkdir(parents=True, exist_ok=True)
        link = KP / kver / "bin/kpatch-build"
        # a wrapper, not a symlink: kpatch-build finds create-diff-object relative to its own path ($0)
        if link.is_symlink() or not link.exists():
            if link.is_symlink():
                link.unlink()
            link.write_text("#!/bin/bash" + chr(10) + f'exec {tree}/kpatch-build/kpatch-build "$@"' + chr(10))
            link.chmod(0o755)
        stj = json.loads((H / "panel/kpatch/v0.9.11-gcc-13" / fx / "status.json").read_text())
        job = {"branch": b, "cve": cve, "stable_sha": stj["stable_sha"], "set": "s50-tier2"}
        B.build(job, 0, kver, "gcc-13")
        dst = T / "kpatch" / f"{kver}-gcc-13" / b / cve
        s = json.loads((dst / "status.json").read_text())
        row = {"commit": c, "tool": tool, "fix": fx, "build_ok": s["ok"], "rc": s["rc"], "seconds": s["seconds"]}
        if s["ok"]:
            built[c] = built.get(c, 0) + 1
            ko = sorted((dst / "build").glob("*.ko"))[0]
            base = sorted((S12 / "results/v0.9.11-gcc-13" / b / cve / "build").glob("*.ko"))[0]
            row["defective"] = score(ko, b, cve); row["base"] = score(base, b, cve)
            row["identical_module"] = row["defective"]["sha256"] == row["base"]["sha256"]
            d, bb = row["defective"], row["base"]
            row["detected_by"] = [k for k, new in (
                ("scope", isinstance(d["scope_missing"], list) and isinstance(bb["scope_missing"], list)
                 and bool(set(d["scope_missing"]) - set(bb["scope_missing"]))),
                ("binding", d["binding"] == "DIVERGENT" and bb["binding"] != "DIVERGENT"),
                ("stale", bool(set(d["stale"]) - set(bb["stale"])))) if new]
            row.update(D.load_check(ko, D.TREE[b], f"t2-{c}-{b}-{cve}"))
        else:
            log = dst / "kpatch-build.log"
            row["log_tail"] = log.read_text(errors="replace")[-600:] if log.exists() else ""
        with open(T / "rows.jsonl", "a") as f:
            f.write(json.dumps(row) + "\n")
        st(f'{c} {fx} build_ok={row["build_ok"]} identical={row.get("identical_module")} '
           f'detected_by={row.get("detected_by")} load={row.get("load_outcome")}')
    st("TIER2 DONE"); (T / "TIER2-DONE").touch()


if __name__ == "__main__":
    main()
