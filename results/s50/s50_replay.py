#!/usr/bin/env python3
"""S50 Part R tier 1, R0 control and G4 (internal/S50-PREREG-2026-11-15.md + addendum 16 Nov).

For every kept panel fix (~/s50/panel/kpatch/v0.9.11-gcc-13/<b>/<cve>/kept) and every tool of ~/s50/tools/BUILD.tsv,
create-diff-object runs on each changed object exactly as kpatch-build v0.9.11 calls it:
  create-diff-object orig/<i> patched/<i> <kobj> <symtab> <Module.symvers> <modname> <out>
(kobj from kobj.json; symtab = kept/vmlinux.symtab or kept/module/<path>.ko.symtab; Module.symvers = the build tree's;
modname = the -n name). Output: per (tool, fix) the exit codes, the output hashes, the functions named in the output's
.rela.kpatch.funcs, and every changed-function line of the tool's log.
R0: tool `base` must reproduce kept/output byte for byte; a fix that fails R0 leaves the panel.
Comparisons are made in s50_replay_score.py, not here.
Detached: setsid nohup /opt/atlas/venvs/lpfid-oracle-v11/bin/python ~/s50/bin/s50_replay.py 6 > ~/s50/replay/run.out 2>&1 &
Writes ~/s50/replay/{rows.jsonl,STATUS,REPLAY-DONE}. Restartable by (tool, fix).
"""
import glob, hashlib, json, os, re, shutil, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

H = Path.home() / "s50"; R = H / "replay"; R.mkdir(parents=True, exist_ok=True)
PANEL = H / "panel/kpatch/v0.9.11-gcc-13"; TOOLS = H / "tools"
LOCK = threading.Lock()


def st(msg):
    with LOCK, open(R / "STATUS", "a") as f:
        f.write(f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] {msg}\n")


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest() if os.path.exists(p) else None


def table_funcs(o):
    """Function names the output object's .rela.kpatch.funcs points at (new_addr targets)."""
    try:
        out = subprocess.run(["readelf", "-rW", o], capture_output=True, text=True, timeout=60).stdout
    except Exception:
        return None
    names, on = [], False
    for line in out.splitlines():
        if line.startswith("Relocation section"):
            on = "'.rela.kpatch.funcs'" in line
            continue
        if on:
            f = line.split()
            if len(f) >= 5 and re.match(r"^[0-9a-f]{16}$", f[0]) and int(f[0], 16) % 56 == 0:
                names.append(f[4])
    return sorted(names)


def tools():
    out = []
    for line in open(TOOLS / "BUILD.tsv"):
        f = line.rstrip("\n").split("\t")
        if len(f) >= 2 and f[1] == "OK":
            out.append(f[0])
    return out


def fixes():
    return sorted(str(p.parent.relative_to(PANEL)) for p in PANEL.glob("*/*/kept"))


def one(tool, fx):
    k = PANEL / fx / "kept"
    st_ = json.loads((PANEL / fx / "status.json").read_text())
    modname = "lp" + st_["cve"].replace("CVE-", "").replace("-", "_")
    kobj = json.loads((k / "kobj.json").read_text())
    cdo = TOOLS / tool / "create-diff-object"
    env = dict(os.environ)   # kpatch-build exports the special-section struct sizes it measured; pass the same
    for line in (k / "kpatch-build.env").read_text().splitlines():
        m = re.match(r'declare -x (\w+_STRUCT_SIZE)="(\d+)"', line)
        if m:
            env[m.group(1)] = m.group(2)
    row = {"tool": tool, "fix": fx, "objects": []}
    with tempfile.TemporaryDirectory(dir=R / "tmp") as td:
        for i in (k / "changed_objs").read_text().split():
            if i == "usr/initramfs_data.o":
                continue
            if not (k / "orig" / i).exists():
                row["objects"].append({"obj": i, "new_object": True}); continue
            name = kobj.get(i, "vmlinux")
            if name == "vmlinux":
                symtab = k / "vmlinux.symtab"
            else:
                c = glob.glob(str(k / "module" / "**" / (name.replace("_", "?") + ".ko.symtab")), recursive=True)
                symtab = Path(c[0]) if c else k / "missing.symtab"
            out = Path(td) / i.replace("/", "__")
            t0 = time.time()
            p = subprocess.run([str(cdo), str(k / "orig" / i), str(k / "patched" / i), name, str(symtab),
                                str(k / "BUILDDIR-Module.symvers"), modname, str(out)],
                               capture_output=True, text=True, timeout=600, env=env)
            log = p.stdout + p.stderr
            row["objects"].append({
                "obj": i, "kobj": name, "rc": p.returncode, "secs": round(time.time() - t0, 2),
                "out_sha256": sha(out), "kept_sha256": sha(k / "output" / i),
                "table": table_funcs(str(out)) if out.exists() else None,
                "changed": sorted(set(re.findall(r"changed function: (\S+)", log))),
                "new": sorted(set(re.findall(r"new function: (\S+)", log))),
                "log_tail": log[-400:] if p.returncode not in (0, 3) else ""})
    return row


def main():
    workers = int(sys.argv[1]) if len(sys.argv) > 1 else 6
    (R / "tmp").mkdir(exist_ok=True); (R / "pid").write_text(str(os.getpid()))
    done = set()
    if (R / "rows.jsonl").exists():
        done = {(r["tool"], r["fix"]) for r in map(json.loads, open(R / "rows.jsonl"))}
    ts, fs = tools(), fixes()
    jobs = [(t, f) for f in fs for t in ts if (t, f) not in done]
    st(f"start: {len(ts)} tools x {len(fs)} kept fixes, {len(jobs)} jobs to run")

    def run(j):
        try:
            r = one(*j)
        except Exception as e:  # noqa: BLE001
            r = {"tool": j[0], "fix": j[1], "error": repr(e)[:300]}
        with LOCK, open(R / "rows.jsonl", "a") as f:
            f.write(json.dumps(r) + "\n")

    with ThreadPoolExecutor(workers) as ex:
        list(ex.map(run, jobs))
    st(f"pass done ({len(jobs)} jobs)")
    if (H / "panel/PANEL-DONE").exists() and not [1 for f in fixes() for t in tools()
                                                  if (t, f) not in {(r["tool"], r["fix"]) for r in map(json.loads, open(R / "rows.jsonl"))}]:
        (R / "REPLAY-DONE").touch(); st("REPLAY DONE")


if __name__ == "__main__":
    main()
