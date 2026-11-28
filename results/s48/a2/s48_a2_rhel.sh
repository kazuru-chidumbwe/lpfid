#!/bin/bash
# S48 addendum A2: rebuild the two RHEL releases that failed L_LINES_BAD (a #line directive in the shipped patch)
# with linecheck_a2.py; outputs in /work/s48-a2, scored with the frozen s48_score.py into results-rhel-a2.jsonl.
# Testbed B, detached: setsid nohup bash s48_a2_rhel.sh &
set -u
H=~/s48; W=~/s47/work; RES=$H/results-rhel-a2.jsonl
PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python
st(){ echo "[$(date -u +%FT%TZ)] $*" >> $H/STATUS-a2; }
cp $H/a2/s48_rhel_one_a2.sh $H/a2/linecheck_a2.py $W/s48bin-a2/
st "start A2 rhel; linecheck_a2 $(sha256sum $H/a2/linecheck_a2.py | cut -c1-16)"
for R in 6_12_0-211_16_1-2-10 6_12_0-211_16_1-2-11; do
  REL=$(ls $W/fetch | grep -F "$R.")
  docker exec rhel10-builder nice bash /work/s48bin-a2/s48_rhel_one_a2.sh "$REL"
  docker exec rhel10-builder chmod -R a+rwX /work/s48-a2 >/dev/null 2>&1
  O=$W/s48-a2/$R
  if tail -1 $O/build.log | grep -q '^DONE' && [ ! -e $O/all/status ]; then
    $PY $H/s48_score.py $O $W/score/$R/ref --pair single >> $RES 2>> $H/score-a2.err
    st "$R scored: $(grep "\"pkg\": \"$R\"" $RES | grep -o '"verdict": "[A-Z_]*"')"
  else st "$R build: $(tail -1 $O/build.log) status: $(cat $O/all/status 2>/dev/null | tr '\n' ' ')"; fi
done
st "A2 rhel DONE"; touch $H/S48-a2-rhel-DONE
