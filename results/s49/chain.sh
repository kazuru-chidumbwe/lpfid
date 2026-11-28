#!/bin/bash
# S49 unattended chain: wait for bases -> smoke (3 non-sample pool fixes per pin) -> mechanical gate -> freeze -> full A/B run
H=~/s49; PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python
st(){ echo "[$(date -u +%FT%TZ)] chain: $*" >> $H/STATUS; }
[ -e $H/BASES-DONE ] || { st "bases: building"; bash $H/bases.sh > $H/bases.out 2>&1; st "bases: $(grep -c BASE_OK $H/bases.out) OK"; }
grep -q BASE_OK $H/bases.out && [ $(grep -c BASE_OK $H/bases.out) -eq 4 ] || { st "STOP: bases not all OK"; exit 1; }
ONLY=$($PY - <<"PY"
import sys; sys.path.insert(0, "/home/test/s49/bin"); import s49_run as r
A = r.part_a(); out = []
for br in r.BRANCHES:
    out += [br + "/" + j["cve"] for j in sorted(r.pool(), key=lambda j: j["cve"]) if j["branch"] == br and (br, j["cve"]) not in A][:3]
print(",".join(out))
PY
)
st "smoke: $ONLY"
nk=$(echo "$ONLY" | tr , '\n' | grep -c /)
[ "$nk" -eq 12 ] || { st "STOP: smoke list has $nk fixes, need 12"; exit 1; }
$PY $H/bin/s49_run.py 6 --only "$ONLY" >> $H/smoke.out 2>&1
bad=0; for k in $(echo $ONLY | tr , " "); do l=$(tail -1 $H/out/$k/build.log 2>/dev/null); echo "$k $l" >> $H/smoke.out
  [ "$l" = DONE ] || bad=1; grep -q EXTRA_BUILD $H/out/$k/build.log 2>/dev/null && bad=1; done
grep -q Traceback $H/smoke.out && bad=1
grep -q ERROR $H/STATUS && bad=1
[ "$(wc -l < $H/results-B.jsonl 2>/dev/null || echo 0)" -eq 12 ] || bad=1
grep -q SCORE_ERROR $H/results-B.jsonl && bad=1
bash $H/bin/basecheck.sh >> $H/smoke.out 2>&1 || bad=1
if [ $bad = 1 ]; then st "STOP: smoke gate failed (see smoke.out)"; exit 1; fi
mkdir -p $H/smoke-archive; mv $H/results-B.jsonl $H/results-A.jsonl $H/smoke-archive/ 2>/dev/null; mv $H/out $H/smoke-archive/out; mkdir -p $H/out
(cd $H/bin && sha256sum s49_base.sh s49_one.sh precond.py s49_run.py scope_diff_a2.py s48_score_a2.py linecheck_a3.py mkl.sh recount.py fix-patch-lines basecheck.sh) > $H/FREEZE.sha256
st "smoke gate passed; frozen; full run starts"
$PY $H/bin/s49_run.py 12 >> $H/run.out 2>&1
(cd $H/bin && sha256sum -c $H/FREEZE.sha256) >> $H/STATUS 2>&1
bash $H/bin/basecheck.sh >> $H/STATUS 2>&1
st "chain finished"
