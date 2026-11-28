#!/bin/bash
# S48 Amazon batch runner (Testbed B), detached: setsid nohup bash s48_run_amzn.sh <list> <ref_base> <tag> &
#   <list>      one kernel-livepatch package per line
#   <ref_base>  reference objects of the binding verdict: <ref_base>/<pkg>/<patch>/... (C2)
#   <tag>       design | heldout | census
#   [sub]       path under <ref_base>/<pkg> that holds the patch dirs (/keep for S26, /ref for S43 and S44)
# Builds with s48_amzn_one.sh in s26-builder, 4 packages at a time, then scores with s48_score.py. Restartable:
# a package whose build.log ends in DONE is not rebuilt, and one already in the results is not rescored.
set -u
H=~/s48; W=$H/amzn; LIST=$1; REF=$2; TAG=$3; SUB=${4:-}; RES=$H/results-$TAG.jsonl
PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python
st(){ echo "[$(date -u +%FT%TZ)] $*" >> $H/STATUS-$TAG; }
st "start $TAG: $(grep -c . $LIST) packages; scope_diff $(sha256sum $H/scope_diff.py | cut -c1-16), recipe $(sha256sum $W/s48_amzn_one.sh | cut -c1-16)"
one(){ p=$1
  if ! tail -1 $W/out/$p/build.log 2>/dev/null | grep -q "^DONE"; then
    docker run --rm -v $W:/work s26-builder bash /work/s48_amzn_one.sh "$p" > /dev/null 2>&1
    docker run --rm -v $W:/work s26-builder chmod -R a+rwX "/work/out/$p" > /dev/null 2>&1
  fi
  if ! tail -1 $W/out/$p/build.log 2>/dev/null | grep -q "^DONE"; then
    echo "{\"pkg\": \"$p\", \"verdict\": \"REFBUILD_FAIL\", \"why\": \"$(tail -1 $W/out/$p/build.log | tr -d '"')\"}" >> $RES
    st "$p build: $(tail -1 $W/out/$p/build.log)"; return
  fi
  grep -q "\"pkg\": \"$p\"" $RES 2>/dev/null || (cd $H && $PY s48_score.py $W/out/$p $REF/$p$SUB >> $RES 2>> $H/score-$TAG.err)
  st "$p scored: $(grep "\"pkg\": \"$p\"" $RES | grep -o '"verdict": "[A-Z_]*"' | sort | uniq -c | tr '\n' ' ')"
}
for p in $(cat $LIST); do
  while [ "$(jobs -rp | wc -l)" -ge 4 ]; do sleep 20; done
  one "$p" &
  sleep 3
done
wait
st "$TAG DONE"; touch $H/S48-$TAG-DONE
