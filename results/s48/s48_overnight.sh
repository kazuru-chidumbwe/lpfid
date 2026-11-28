#!/bin/bash
# S48 overnight orchestrator (Testbed B), detached: setsid nohup bash s48_overnight.sh &
# 1. waits for the recipe smoke tests: one btrfs design package (Amazon) and one package per cumulative distribution;
# 2. gate: the btrfs modules SCOPE_COMPLETE, every smoke build ends DONE with no status file; otherwise stops;
# 3. freeze: sha256 of every tool file to FREEZE.sha256; RHEL and OpenAnolis smoke outputs removed (rebuilt frozen);
# 4. evaluation: Amazon held-out then census (lane 1) beside RHEL, openEuler, OpenAnolis (lane 2).
set -u
H=~/s48; cd $H
st(){ echo "[$(date -u +%FT%TZ)] $*" >> $H/STATUS-overnight; }
st "waiting for designfix and smoke"
until [ -e $H/S48-smokeamzn-DONE ] && [ -e $H/smoke/SMOKE-DONE ]; do sleep 60; done
bad=""
n=$(grep -c '"verdict": "SCOPE_COMPLETE"' results-smokeamzn.jsonl 2>/dev/null)
grep 'CVE-2025-21753' results-smokeamzn.jsonl | grep -q '"verdict": "SCOPE_COMPLETE"' || bad="$bad btrfs-not-complete"
grep -q 'REFBUILD_FAIL\|SCOPE_CANDIDATE' results-smokeamzn.jsonl && bad="$bad smokeamzn-fail-or-candidate"
R=~/s47/work/s48/6_12_0-211_16_1-1-1; O=$H/oe/s48/kernel-6.6.0-28.0.0.34.oe2403-ACC-1-7.x86_64
A=$(ls -d ~/s34-anolis/s48/* | head -1)
tail -1 $R/build.log | grep -q '^DONE' && [ ! -e $R/all/status ] || bad="$bad rhel-smoke"
[ -e $O/PKG-DONE ] && [ ! -e $O/all/status ] || bad="$bad oe-smoke"
tail -1 $A/build.log | grep -q '^DONE' && [ ! -e $A/all/status ] || bad="$bad anolis-smoke"
for d in $R $O $A; do [ -n "$(find $d/all/L -name '*.o' 2>/dev/null | head -1)" ] || bad="$bad no-L-object:$(basename $d)"; done
if [ -n "$bad" ]; then st "GATE FAILED:$bad (smokeamzn complete rows: $n); nothing launched"; touch $H/S48-GATE-FAILED; exit 1; fi
st "gate passed (smokeamzn complete rows: $n)"
sha256sum scope_diff.py s48_score.py recount.py mkl.sh linecheck.py s48_amzn_one.sh s48_rhel_one.sh s48_oe_one.sh \
  s48_anolis_one.sh s48_run_amzn.sh s48_run_single.sh amzn/fix-patch-lines > FREEZE.sha256
cmp -s s48_amzn_one.sh amzn/s48_amzn_one.sh && cmp -s mkl.sh amzn/mkl.sh && cmp -s linecheck.py amzn/linecheck.py \
  || { st "GATE FAILED: amzn workspace copies differ from the frozen files"; touch $H/S48-GATE-FAILED; exit 1; }
st "frozen: $(sha256sum FREEZE.sha256 | cut -c1-16)"
# the smoke outputs are root-owned (written in the containers); moved aside there, so the run rebuilds them frozen
docker exec rhel10-builder sh -c "mkdir -p /work/s48-smoke && mv /work/s48/$(basename $R) /work/s48-smoke/"
docker exec s34a7 sh -c "mkdir -p /work/s48-smoke && mv /work/s48/$(basename $A) /work/s48-smoke/"
[ -e $R ] || [ -e $A ] && { st "GATE FAILED: smoke outputs not moved"; touch $H/S48-GATE-FAILED; exit 1; }
( bash s48_run_amzn.sh $H/list-heldout.txt ~/s43/x86 heldout /ref; bash s48_run_amzn.sh $H/list-census.txt ~/s44/x86 census /ref ) > run-amzn-eval.out 2>&1 &
( bash s48_run_single.sh rhel; bash s48_run_single.sh oe; bash s48_run_single.sh anolis ) > run-single-eval.out 2>&1 &
st "evaluation launched"
wait
sha256sum -c --quiet FREEZE.sha256 >> $H/STATUS-overnight 2>&1 && st "tool unchanged during the run" || st "TOOL FILES CHANGED DURING THE RUN"
st "overnight DONE"; touch $H/S48-overnight-DONE
