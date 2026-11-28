#!/usr/bin/env python3
"""S50 Part R panel (internal/S50-PREREG-2026-11-15.md): rebuild every panel fix once with kpatch-build v0.9.11 by
the S12 command line (s12build.build, imported unchanged) and keep kpatch's temporary directory, so that reverted
create-diff-object binaries can be rerun on the same object pairs.

Panel: the S12 v0.9.11-gcc-13 fixes on 6.1, 6.6, 6.12 whose S12 build succeeded (123), plus the S49 confirmation
kpatch fixes whose build succeeded. One thread per branch; branch b uses build worker WORKER[b], whose tree for b is
a symlink to the w0 tree (disk), and its own HOME, so the threads never share a tree or a temp dir.

Per fix, after the build: ~/.kpatch/tmp is copied to <dst>/kept/ (minus kernel-backup), the build tree's
Module.symvers to <dst>/kept/BUILDDIR-Module.symvers, and kobj.json maps each changed object to its kernel object
(vmlinux or module name, from the tree's .mod files).
Detached: setsid nohup /opt/atlas/venvs/lpfid-oracle-v11/bin/python ~/s50/bin/s50_panel.py > ~/s50/panel/run.out 2>&1 &
Writes ~/s50/panel/{STATUS,PANEL-DONE}. Restartable (a fix with kept/ is not redone).
"""
import importlib.util, json, os, shutil, subprocess, sys, threading, time
from pathlib import Path

H = Path.home() / "s50"; P = H / "panel"; P.mkdir(parents=True, exist_ok=True)
S12 = Path("/opt/atlas/s12")
WORKER = {"6.1": 0, "6.6": 2, "6.12": 3}
LOCK = threading.Lock()


def log(msg):
    with LOCK, open(P / "STATUS", "a") as f:
        f.write(f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] {msg}\n")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


B = load("s12build", S12 / "s12build.py")
B.log = log
os.environ["S12_RESULTS"] = str(P / "kpatch")      # dst: panel/kpatch/v0.9.11-gcc-13/<branch>/<cve>


def jobs():
    out = []
    for b in WORKER:
        sel = json.loads((S12 / "out" / b / "selection.json").read_text())
        for kind in ("main", "overcap"):
            for j in sel[kind]:
                st = S12 / "results/v0.9.11-gcc-13" / b / j["cve"] / "status.json"
                if st.exists() and json.loads(st.read_text())["ok"]:
                    out.append({**j, "branch": b, "set": "s12"})
    for st in sorted((Path.home() / "s49/confirm/kpatch/v0.9.11-gcc-13").glob("*/*/status.json")):
        s = json.loads(st.read_text())
        if s["ok"] and not any(x["branch"] == s["branch"] and x["cve"] == s["cve"] for x in out):
            out.append({"branch": s["branch"], "cve": s["cve"], "stable_sha": s["stable_sha"], "set": "s49confirm"})
    return out


def kobj_map(tree: Path, changed):
    mods = {}
    for m in tree.rglob("*.mod"):
        try:
            for line in m.read_text().split():
                mods[os.path.normpath(os.path.relpath(tree / line, tree) if not line.startswith("/") else
                                      os.path.relpath(line, tree))] = m.stem.replace("-", "_")
        except (OSError, UnicodeDecodeError):
            pass
    return {o: mods.get(os.path.normpath(o), "vmlinux") for o in changed}


def one(j):
    b, cve = j["branch"], j["cve"]
    w = WORKER[b]
    dst = P / "kpatch/v0.9.11-gcc-13" / b / cve
    if (dst / "kept").exists():
        return
    B.build(j, w, "v0.9.11", "gcc-13")
    st = json.loads((dst / "status.json").read_text())
    if not st["ok"]:
        log(f"{b} {cve} build failed in panel rebuild; not in panel")
        return
    home = S12 / "work" / f"w{w}" / "home"
    tmp = home / ".kpatch/tmp"
    tree = S12 / "work" / f"w{w}" / b
    shutil.copytree(tmp, dst / "kept.part", ignore=shutil.ignore_patterns("kernel-backup"), symlinks=True)
    shutil.copy2(tree / "Module.symvers", dst / "kept.part/BUILDDIR-Module.symvers")
    changed = (tmp / "changed_objs").read_text().split()
    (dst / "kept.part/kobj.json").write_text(json.dumps(kobj_map(tree, changed), indent=1))
    (dst / "kept.part").rename(dst / "kept")
    log(f"{b} {cve} kept ({len(changed)} objects)")


def lane(b, lst):
    for j in lst:
        try:
            one(j)
        except Exception as e:  # noqa: BLE001
            log(f"{b} {j['cve']} ERROR {e!r}")


def main():
    (P / "run.pid").write_text(str(os.getpid()))
    for b, w in WORKER.items():                       # lane trees: symlinks to the w0 trees
        if w:
            d = S12 / "work" / f"w{w}"; d.mkdir(parents=True, exist_ok=True)
            if not (d / b).exists():
                os.symlink(S12 / "work/w0" / b, d / b)
    js = jobs()
    log(f"START panel {len(js)} fixes: " + ", ".join(f"{b}={sum(1 for x in js if x['branch'] == b)}" for b in WORKER))
    th = [threading.Thread(target=lane, args=(b, [x for x in js if x["branch"] == b])) for b in WORKER]
    for t in th:
        t.start()
    for t in th:
        t.join()
    log("PANEL DONE")
    (P / "PANEL-DONE").touch()


if __name__ == "__main__":
    sys.exit(main())
