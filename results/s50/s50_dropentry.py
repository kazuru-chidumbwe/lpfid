#!/usr/bin/env python3
"""S50 Part D (internal/S50-PREREG-2026-11-15.md): `dropentry` mutants of the S49 Part A real-fix modules.

Population: rows of ~/s49/results-A.jsonl with a scored module (no error, no NO_MODULE/REFBUILD_FAIL) whose generator
is kpatch-v0.9.11 or klp-build-6.19, outside the confirmation set. Per module up to 10 entries, seeded
random.Random(int(sha256("dropentry:" + module_sha256)[:8], 16)).
Per mutant: (1) scope check = the frozen S49 A2 scorer (s48_score_a2.run) with the fix's S49 O/L/P objects;
detected = the dropped function reported MISSING; (2) binding check (blind-reloc-oracle-v2.1) on parent and mutant;
(3) load check under KVM on the pin (S12/S49 protocol) for a seeded sample of 30 mutants.
Detached: setsid nohup /opt/atlas/venvs/lpfid-oracle-v11/bin/python ~/s50/bin/s50_dropentry.py > ~/s50/drop/run.out 2>&1 &
Writes ~/s50/drop/{results.jsonl,STATUS,SHA256SUMS,DONE}. Restartable by mutant id.
"""
import glob, hashlib, json, os, random, re, shutil, subprocess, sys, time
from pathlib import Path

H = Path.home() / "s50"; W = H / "drop"; W.mkdir(parents=True, exist_ok=True)
S49 = Path.home() / "s49"; S12 = Path("/opt/atlas/s12"); C = Path("/opt/atlas/livepatch-corpus")
PY = "/opt/atlas/venvs/lpfid-oracle-v11/bin/python"
ORACLE = Path.home() / "s44/blind-reloc-oracle-v2.1.py"
MUT = H / "bin/dropentry_mutate.py"
TREE = {"6.1": C / "linux-second-pin", "6.6": C / "pilot-work/linux", "6.12": C / "linux-6.12.51", "6.19": C / "linux-6.19"}
sys.path.insert(0, str(S49 / "bin"))
import s48_score_a2 as sc        # noqa: E402  (frozen)
import scope_diff_s49 as sd      # noqa: E402  (norm only)


def st(msg):
    with open(W / "STATUS", "a") as f:
        f.write(f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] {msg}\n")


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def mdir(gen, br, cve):
    if gen == "kpatch-v0.9.11":
        return S12 / "results/v0.9.11-gcc-13" / br / cve
    return S12 / "results/klp-gcc-13/6.19" / cve


def oracle(ko, md, tree):
    refs = sorted(str(p) for p in (md / "patched").rglob("*.o")) if (md / "patched").exists() else []
    if (md / "patch-hook.o").exists():
        refs.append(str(md / "patch-hook.o"))
    p = subprocess.run([PY, str(ORACLE), str(ko), *refs, "--vmlinux", str(tree / "vmlinux"), "--modules-dir", str(tree)],
                       capture_output=True, text=True, timeout=3600)
    try:
        o = json.loads(p.stdout)
        return o.get("overall_verdict"), o.get("divergent_functions")
    except Exception:
        return "ERROR " + (p.stderr or p.stdout)[-120:], None


INIT = r"""#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null
echo LC_BOOTED
insmod /m.ko
echo "LC_INSMOD_RC=$?"
n=0; en=; tr=
while [ $n -lt 60 ]; do
  for d in /sys/kernel/livepatch/*; do
    [ -d "$d" ] || continue
    en=$(cat $d/enabled 2>/dev/null); tr=$(cat $d/transition 2>/dev/null)
  done
  if [ "$en" = "1" ] && [ "$tr" = "0" ]; then break; fi
  sleep 1; n=$((n+1))
done
echo "LC_ENABLED=$en"
echo "LC_TRANSITION=$tr"
find /sys/kernel/livepatch -mindepth 3 -maxdepth 3 -type d | sed 's/^/LC_FUNC /'
dmesg | grep -i -E "livepatch|kpatch|klp|module|BUG|Oops" | sed 's/^/LC_DMESG /'
echo LC_DONE
poweroff -f
"""


def load_check(ko, tree, mid):
    t = W / "work" / (mid + ".tree")
    shutil.rmtree(t, ignore_errors=True)
    for d in ("bin", "proc", "sys", "dev"):
        (t / d).mkdir(parents=True)
    shutil.copy2("/usr/bin/busybox", t / "bin/busybox")
    for a in "sh mount cat ls dmesg poweroff insmod sleep grep echo find sed basename".split():
        os.symlink("busybox", t / "bin" / a)
    shutil.copy2(ko, t / "m.ko")
    (t / "init").write_text(INIT); os.chmod(t / "init", 0o755)
    rd = W / "work" / (mid + ".initrd.gz")
    subprocess.run(f"cd {t} && find . -print0 | cpio --null -o --format=newc 2>/dev/null | gzip -1 > {rd}",
                   shell=True, check=True)
    logf = W / "logs" / (mid + ".log")
    with open(logf, "w") as out:
        subprocess.run(["timeout", "180", "qemu-system-x86_64", "-enable-kvm", "-m", "1024", "-smp", "2", "-nographic",
                        "-no-reboot", "-kernel", str(tree / "arch/x86/boot/bzImage"), "-initrd", str(rd), "-append",
                        "console=ttyS0 panic=-1 nokaslr init=/init"], stdin=subprocess.DEVNULL, stdout=out,
                       stderr=subprocess.STDOUT)
    shutil.rmtree(t, ignore_errors=True); rd.unlink(missing_ok=True)
    log = logf.read_text(errors="replace")
    g = lambda k: (re.findall(k + r"=(\S*)", log) or [""])[0].strip()
    rc, en, tr = g("LC_INSMOD_RC"), g("LC_ENABLED"), g("LC_TRANSITION")
    if "LC_BOOTED" not in log:
        o = "BOOT_FAIL"
    elif rc != "0":
        o = "LOAD_FAIL"
    elif en == "1" and tr == "0":
        o = "LOADED_ENABLED"
    elif en == "1":
        o = "TIMEOUT"
    elif "LC_DONE" in log:
        o = "NOT_ENABLED"
    else:
        o = "TIMEOUT"
    return {"load_outcome": o, "oops": bool(re.search(r"Oops|BUG:", log)),
            "patched_functions": sorted(x.strip().split("/")[-1] for x in re.findall(r"LC_FUNC (\S+)", log))}


def main():
    (W / "pid").write_text(str(os.getpid()))
    for d in ("mut", "work", "logs"):
        (W / d).mkdir(exist_ok=True)
    frozen = [S49 / "bin/s48_score_a2.py", S49 / "bin/scope_diff_a2.py", S49 / "bin/scope_diff_s49.py", ORACLE, MUT,
              Path(__file__)]
    (W / "FREEZE.sha256").write_text("".join(f"{sha(p)}  {p}\n" for p in frozen))
    rows = [json.loads(l) for l in open(S49 / "results-A.jsonl")]
    pop = [r for r in rows if r.get("generator") in ("kpatch-v0.9.11", "klp-build-6.19") and r.get("set") != "confirm"
           and "error" not in r and r.get("verdict") not in ("NO_MODULE", "REFBUILD_FAIL") and r.get("ko")]
    plan = []
    for r in pop:
        md = mdir(r["generator"], r["branch"], r["cve"]); ko = md / "build" / r["ko"]
        if not ko.exists():
            continue
        n = int(subprocess.run([PY, str(MUT), "count", str(ko)], capture_output=True, text=True).stdout.strip() or 0)
        h = sha(ko)
        ks = list(range(n)); random.Random(int(hashlib.sha256(("dropentry:" + h).encode()).hexdigest()[:8], 16)).shuffle(ks)
        for k in sorted(ks[:10]):
            plan.append({"branch": r["branch"], "cve": r["cve"], "generator": r["generator"], "parent": str(ko),
                         "parent_sha256": h, "entries": n, "k": k, "id": f'{r["branch"]}-{r["cve"]}-{k}'})
    loadset = set(x["id"] for x in random.Random(0x5050D).sample(plan, min(30, len(plan))))
    (W / "plan.jsonl").write_text("".join(json.dumps(x) + "\n" for x in plan))
    st(f"start: {len(pop)} modules, {len(plan)} mutants, {len(loadset)} load checks")
    done = {json.loads(l)["id"] for l in open(W / "results.jsonl")} if (W / "results.jsonl").exists() else set()
    parent_cache = {}
    for x in plan:
        if x["id"] in done:
            continue
        D = S49 / "out" / x["branch"] / x["cve"]; md = mdir(x["generator"], x["branch"], x["cve"]); tree = TREE[x["branch"]]
        m = W / "mut" / (x["id"] + ".ko")
        p = subprocess.run([PY, str(MUT), "drop", x["parent"], str(x["k"]), str(m)], capture_output=True, text=True)
        row = dict(x)
        if p.returncode:
            row["outcome"] = "MUTATE_FAIL"; row["err"] = p.stderr[-300:]
        else:
            row.update(json.loads(p.stdout)); row["mutant_sha256"] = sha(m)
            dn = sd.norm(row["dropped_name"])
            if x["parent"] not in parent_cache:
                rp = sc.run(Path(x["parent"]), D, [D / "fix.patch"])
                parent_cache[x["parent"]] = (rp, oracle(Path(x["parent"]), md, tree))
            rp, (bp, bpd) = parent_cache[x["parent"]]
            rm = sc.run(m, D, [D / "fix.patch"])
            if "error" in rm or "error" in rp:
                row["outcome"] = "SCORE_ERROR"; row["err"] = (rm.get("error") or rp.get("error"))[-300:]
            else:
                row["in_f_delta"] = dn in set(rp.get("f_delta", []))
                row["parent_missing"] = sorted(mm["function"] for mm in rp.get("missing", []))
                row["mutant_missing"] = sorted(mm["function"] for mm in rm.get("missing", []))
                row["detected"] = dn in row["mutant_missing"] and dn not in row["parent_missing"]
                row["outcome"] = ("DETECTED" if row["detected"] else "MISSED") if row["in_f_delta"] else "NOT_A_FAULT"
            bm, bmd = oracle(m, md, tree)
            row.update({"binding_parent": bp, "binding_mutant": bm, "binding_mutant_divergent": bmd})
            if x["id"] in loadset:
                row.update(load_check(m, tree, x["id"]))
        with open(W / "results.jsonl", "a") as f:
            f.write(json.dumps(row) + "\n")
        st(f'{x["id"]} {row["outcome"]} binding {row.get("binding_parent")}->{row.get("binding_mutant")} '
           f'load {row.get("load_outcome", "-")}')
    subprocess.run(f"cd {W} && sha256sum results.jsonl plan.jsonl FREEZE.sha256 > SHA256SUMS", shell=True)
    st("DONE"); (W / "DONE").touch()


if __name__ == "__main__":
    main()
