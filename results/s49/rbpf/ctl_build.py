#!/usr/bin/env python3
"""S49 R-bpf control module: the S11 klp-build command on CVE-2026-31525 in worker tree w1/6.19, with klp-diff.c
adding "jumptable." to is_uncorrelated_static_local's list. The tree is restored to the tarball before and after
(s12build.src_copy). Output ~/s49/rbpf/ctl/ (fix.patch, klp-build.log, build/*.ko, objtool.diff)."""
import importlib.util, os, shutil, subprocess, sys
from pathlib import Path
S12 = Path("/opt/atlas/s12"); OUT = Path.home() / "s49/rbpf/ctl"
spec = importlib.util.spec_from_file_location("s11klp", S12 / "s11klp.py"); K = importlib.util.module_from_spec(spec)
spec.loader.exec_module(K); B = K.B
B.log = lambda m: print(m, flush=True)
shutil.rmtree(OUT, ignore_errors=True); (OUT / "build").mkdir(parents=True)
patch = OUT / "fix.patch"
shutil.copy2(S12 / "results/klp-gcc-13/6.19/CVE-2026-31525/fix.patch", patch)
src = B.src_copy(1, "6.19")
f = src / "tools/objtool/klp-diff.c"; t = f.read_text()
assert t.count('\t\t"CSWTCH.",\n') == 1
f.write_text(t.replace('\t\t"CSWTCH.",\n', '\t\t"CSWTCH.",\n\t\t"jumptable.",\n'))
(OUT / "objtool.diff").write_text(subprocess.run(["diff", "-u", str(B.PRISTINE / "linux-6.19/tools/objtool/klp-diff.c"), str(f)],
                                                 capture_output=True, text=True).stdout)
shutil.rmtree(src / "klp-tmp", ignore_errors=True)
env = dict(os.environ, PATH=f"{B.gccbin('gcc-13')}:{os.environ['PATH']}")
cmd = ["./scripts/livepatch/klp-build", "-T", "--no-replace", f"-j{B.JOBS_PER_WORKER}", "-o", str(OUT / "build/lp2026_31525.ko"), str(patch)]
r = subprocess.run(cmd, cwd=src, capture_output=True, text=True, env=env)
(OUT / "klp-build.log").write_text(" ".join(cmd) + "\n" + r.stdout + r.stderr)
print("rc", r.returncode, "ko", sorted(p.name for p in (OUT / "build").glob("*.ko")))
B.src_copy(1, "6.19")   # restore the tree (klp-diff.c back to the tarball)
print("restored", (src / "tools/objtool/klp-diff.c").read_text() == (B.PRISTINE / "linux-6.19/tools/objtool/klp-diff.c").read_text())
