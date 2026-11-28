#!/usr/bin/env python3
"""S49 Part B confirmation (internal/S49-PREREG-2026-11-07.md, "Confirmation"). Every PRECOND fix outside the drawn
samples is built with the study's generator and its module scored as in Part A:
  6.1, 6.6, 6.12: kpatch-build v0.9.11, gcc 13.3.0, by s12build.build() (the S12 command line, unchanged);
  6.19:           klp-build, by s11klp.build() (the S11 command line, unchanged).
Both build functions are imported from /opt/atlas/s12 unchanged; only their output roots and log are redirected,
so nothing under /opt/atlas/s12/results is touched. Scoring is s49_run.one() (frozen) with ~/s49/confirm as home:
O, P and L by s49_one.sh, scope_diff_a2 via s48_score_a2, controls C1-C4. Cap 40 per generator, seeded draw
random.Random(0xe65245d8 + 49) if more. Worker 0 build trees; a tree this driver creates is removed afterwards.
Detached: setsid nohup /opt/atlas/venvs/lpfid-oracle-v11/bin/python ~/s49/bin/s49_confirm.py > ~/s49/confirm/run.out 2>&1 &
Writes ~/s49/confirm/{results-A.jsonl,STATUS,CONFIRM-DONE}. Restartable (a build with status.json is not redone).
"""
import importlib.util, json, os, random, shutil, sys, time
from pathlib import Path

H = Path.home() / "s49"; C = H / "confirm"; C.mkdir(parents=True, exist_ok=True)
S12 = Path("/opt/atlas/s12")
sys.path.insert(0, str(H / "bin"))
import s49_run as r   # noqa: E402  (frozen)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


def log(msg):
    with open(C / "STATUS", "a") as f:
        f.write(f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] {msg}\n")


B = load("s12build", S12 / "s12build.py")
K = load("s11klp", S12 / "s11klp.py")
B.log = log; K.B.log = log
K.S12 = C / "klp"                                # klp dst: confirm/klp/results/klp-gcc-13/6.19/<cve>
os.environ["S12_RESULTS"] = str(C / "kpatch")   # kpatch dst: confirm/kpatch/v0.9.11-gcc-13/<branch>/<cve>
r.H = C; r.OUT = C / "out"                       # scoring rows and work dirs under confirm/


def main():
    (C / "run.pid").write_text(str(os.getpid()))
    rows = [json.loads(l) for l in open(H / "results-B.jsonl")]
    pre = [x for x in rows if x["verdict"] == "PRECOND" and not x["in_sample"]]
    shas = {(j["branch"], j["cve"]): j["sha"] for j in r.pool()}
    kp = sorted([x for x in pre if x["branch"] != "6.19"], key=lambda x: (x["branch"], x["cve"]))
    klp = sorted([x for x in pre if x["branch"] == "6.19"], key=lambda x: x["cve"])
    for name, lst in (("kpatch", kp), ("klp", klp)):
        if len(lst) > 40:
            lst[:] = sorted(random.Random(0xe65245d8 + 49).sample(lst, 40), key=lambda x: (x["branch"], x["cve"]))
        log(f"confirm set {name}: {len(lst)} " + " ".join(f'{x["branch"]}/{x["cve"]}' for x in lst))
    A = {}
    for x in kp + klp:
        br, cve = x["branch"], x["cve"]
        job = {"branch": br, "cve": cve, "stable_sha": shas[(br, cve)], "set": "confirm"}
        if br == "6.19":
            K.build(job, 0)
            A[(br, cve)] = ("klp-build-6.19", C / "klp/results/klp-gcc-13/6.19" / cve, "confirm")
        else:
            made = not (S12 / "work/w0" / br).exists()
            B.build(job, 0, "v0.9.11", "gcc-13")
            A[(br, cve)] = ("kpatch-v0.9.11", C / "kpatch/v0.9.11-gcc-13" / br / cve, "confirm")
            if made and br not in {y["branch"] for y in kp[kp.index(x) + 1:]}:
                shutil.rmtree(S12 / "work/w0" / br, ignore_errors=True)   # tree created here, branch finished
                log(f"removed build tree w0/{br} (created by this driver)")
    log("builds done; scoring")
    doneA = r.done_keys("results-A.jsonl")
    doneB = set(A)   # no Part B rows here: those are in ~/s49/results-B.jsonl
    counter = [0]
    for (br, cve) in A:
        r.one({"branch": br, "cve": cve, "sha": shas[(br, cve)], "pool": "confirm"}, A, doneA, doneB, counter)
        log(f"scored {br}/{cve}")
    log("CONFIRM DONE")
    (C / "CONFIRM-DONE").touch()


if __name__ == "__main__":
    main()
