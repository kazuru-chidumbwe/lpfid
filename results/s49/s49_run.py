#!/usr/bin/env python3
"""S49 orchestrator, Parts A and B (internal/S49-PREREG-2026-11-07.md). Detached on Testbed B:
    setsid nohup /opt/atlas/venvs/lpfid-oracle-v11/bin/python ~/s49/bin/s49_run.py <workers> [--only LIST] &
Writes ~/s49/results-B.jsonl (every pool fix), ~/s49/results-A.jsonl (every Part A module), ~/s49/STATUS,
~/s49/run.pid, ~/s49/S49-AB-DONE. Restartable: a fix whose build.log ends in a final state and whose rows exist is
not redone.
"""
import csv, json, os, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

H = Path.home() / "s49"; BIN = H / "bin"; OUT = H / "out"; S12 = Path("/opt/atlas/s12")
PY = sys.executable
sys.path.insert(0, str(BIN))
import s48_score_a2 as sc   # noqa: E402  (frozen A2 scorer: run, c1, c2, c3; imports scope_diff_a2 from BIN)

csv.field_size_limit(sys.maxsize)   # candidates.tsv `files` column reaches 3.4 MB on merge-sized commits
LOCK = threading.Lock()
BRANCHES = ["6.1", "6.6", "6.12", "6.19"]


def st(msg):
    with LOCK, open(H / "STATUS", "a") as f:
        f.write(f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] {msg}\n")


def emit(name, rec):
    with LOCK, open(H / name, "a") as f:
        f.write(json.dumps(rec) + "\n")


def done_keys(name):
    p = H / name
    return {(r["branch"], r["cve"]) for r in map(json.loads, open(p))} if p.exists() else set()


def part_a():
    """(branch, cve) -> (generator, module dir) for every drawn real fix."""
    a = {}
    for br in ("6.1", "6.6", "6.12"):
        s = json.load(open(S12 / "out" / br / "selection.json"))
        for kind in ("main", "overcap"):
            for j in s[kind]:
                a[(br, j["cve"])] = ("kpatch-v0.9.11", S12 / "results/v0.9.11-gcc-13" / br / j["cve"], kind)
    s = json.load(open(S12 / "out/6.19/selection.json"))
    for kind in ("main", "overcap"):
        for j in s[kind]:
            a[("6.19", j["cve"])] = ("klp-build-6.19", S12 / "results/klp-gcc-13/6.19" / j["cve"], kind)
    for j in json.load(open(S12 / "out/6.19/heldout-h.json"))["heldout"]:
        a[("6.19", j["cve"])] = ("klp-build-6.19", S12 / "s11-heldout/stock" / j["cve"], "heldout")
    return a


def pool():
    jobs = []
    for br in BRANCHES:
        for r in csv.DictReader(open(S12 / "out" / br / "candidates.tsv"), delimiter="\t"):
            if r["failed_step"] in ("", "7"):
                jobs.append({"branch": br, "cve": r["cve"], "sha": r["stable_sha"],
                             "pool": "eligible" if r["failed_step"] == "" else "overcap"})
    return jobs


def score_a(job, D, gen, mdir, kind):
    rec = {"branch": job["branch"], "cve": job["cve"], "generator": gen, "set": kind}
    kos = sorted((mdir / "build").glob("*.ko"))
    last = (D / "build.log").read_text().strip().splitlines()[-1:] or [""]
    if not kos:
        rec["verdict"] = "NO_MODULE"; emit("results-A.jsonl", rec); return
    if last[0] != "DONE":
        rec["verdict"] = "REFBUILD_FAIL"; rec["why"] = last[0]; emit("results-A.jsonl", rec); return
    ko, patches = kos[0], [D / "fix.patch"]
    r = sc.run(ko, D, patches)
    rec.update({"ko": ko.name, **r})
    if "error" not in r and r.get("unpaired_objects"):
        rec["verdict"] = "REFBUILD_FAIL"; rec["why"] = "objects not built: " + " ".join(r["unpaired_objects"])
    elif "error" not in r:
        names = set(r["f_m"])
        if gen.startswith("kpatch"):
            rec["C2"] = sc.c2(D, mdir / "patched", names) if (mdir / "patched").exists() else "no reference dir"
            log = mdir / "kpatch-internal-build.log"
            if log.exists():
                rec["C3"] = sc.c3(ko, D, patches, log)
        if names:
            drop = sorted(names & set(r["f_delta"])) or sorted(names)
            r4 = sc.run(ko, D, patches, drop=drop[0])
            rec["C4"] = {"dropped": drop[0], "reported_missing":
                         any(m["function"] == drop[0] for m in r4.get("missing", [])),
                         "in_f_delta": drop[0] in r["f_delta"]}
        else:
            rec["C4"] = "empty F_M"
    rec["C1"] = c1(D)
    emit("results-A.jsonl", rec)


def c1(D):
    out = {"equal": 0, "differ": []}
    for c in (D / "C1").rglob("*.o") if (D / "C1").exists() else []:
        rel = c.relative_to(D / "C1"); o = D / "O" / rel
        if o.exists():
            a, _ = sc.sd.Obj(str(c)).table("STT_FUNC"); b, _ = sc.sd.Obj(str(o)).table("STT_FUNC")
            if a == b:
                out["equal"] += 1
            else:
                out["differ"].append(str(rel))
    return out


def one(job, A, doneA, doneB, counter):
    key = (job["branch"], job["cve"])
    D = OUT / job["branch"] / job["cve"]
    inA = key in A
    if key in doneB and (not inA or key in doneA):
        return
    log = D / "build.log"
    final = log.exists() and (log.read_text().strip().splitlines()[-1:] or [""])[0].split(" ")[0] in (
        "DONE", "PATCH_FAIL", "L_PATCH_FAIL", "L_LINES_BAD", "OBJ_FAIL", "NO_C_FILE")
    if not final or (inA and not (D / "P").exists() and log.read_text().strip().endswith("DONE")):
        subprocess.run(["bash", str(BIN / "s49_one.sh"), job["branch"], job["cve"], job["sha"], str(D),
                        "1" if inA else "0"], timeout=7200)
    last = (log.read_text().strip().splitlines()[-1:] or [""])[0]
    if key not in doneB:
        rec = {"branch": job["branch"], "cve": job["cve"], "pool": job["pool"], "in_sample": inA}
        if last == "DONE":
            p = subprocess.run([PY, str(BIN / "precond.py"), str(D)], capture_output=True, text=True, timeout=1800)
            try:
                rec.update(json.loads(p.stdout))
            except Exception:
                rec.update({"verdict": "SCORE_ERROR", "err": (p.stderr or p.stdout)[-300:]})
        else:
            rec["verdict"] = last.split(" ")[0] or "NO_LOG"; rec["why"] = last
        extra = [l for l in log.read_text().splitlines() if l.startswith("EXTRA_BUILD")]
        if extra:
            rec["extra_build"] = extra[:3]
        emit("results-B.jsonl", rec)
    if inA and key not in doneA:
        gen, mdir, kind = A[key]
        score_a(job, D, gen, mdir, kind)
    with LOCK:
        counter[0] += 1
        n = counter[0]
    if n % 25 == 0:
        st(f"progress {n} fixes this session")


def main():
    workers = int(sys.argv[1])
    only = sys.argv[sys.argv.index("--only") + 1].split(",") if "--only" in sys.argv else None
    (H / "run.pid").write_text(str(os.getpid()))
    A = part_a(); jobs = pool()
    keys = {(j["branch"], j["cve"]) for j in jobs}
    missing = [k for k in A if k not in keys]
    if missing:
        st(f"Part A fixes not in the pool (added): {missing}")
        for br, cve in missing:
            sha = next(r["stable_sha"] for r in csv.DictReader(open(S12 / "out" / br / "candidates.tsv"),
                       delimiter="\t") if r["cve"] == cve)
            jobs.append({"branch": br, "cve": cve, "sha": sha, "pool": "sample-only"})
    if only:
        jobs = [j for j in jobs if f'{j["branch"]}/{j["cve"]}' in only]
    # Part A fixes first, so the generator result arrives early
    jobs.sort(key=lambda j: ((j["branch"], j["cve"]) not in A, BRANCHES.index(j["branch"]), j["cve"]))
    doneA, doneB = done_keys("results-A.jsonl"), done_keys("results-B.jsonl")
    st(f"start workers={workers} jobs={len(jobs)} partA={len(A)} doneA={len(doneA)} doneB={len(doneB)}")
    counter = [0]
    with ThreadPoolExecutor(workers) as ex:
        for f in [ex.submit(one, j, A, doneA, doneB, counter) for j in jobs]:
            try:
                f.result()
            except Exception as e:  # noqa: BLE001
                st(f"ERROR {e!r}")
    st("DONE A and B")
    if not only:
        (H / "S49-AB-DONE").touch()


if __name__ == "__main__":
    main()
