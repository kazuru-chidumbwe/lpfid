#!/bin/bash
# S48 addendum A3: rebuild the five Amazon census packages that failed L_LINES_BAD on CVE-2023-5717 (end-of-file
# append) with linecheck_a3.py. Workspace ~/s48/a3amzn holds copies of the frozen recipe files; the only change is
# the line-check path in s48_amzn_one.sh. Scored with the frozen s48_score.py (results-census-a3build-frozen.jsonl)
# and with s48_score_a2.py (results-census-a3.jsonl).
# Testbed B, detached: setsid nohup bash a3/s48_a3_amzn.sh &
set -u
H=~/s48; W=$H/a3amzn; PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python
st(){ echo "[$(date -u +%FT%TZ)] $*" >> $H/STATUS-a3; }
mkdir -p $W
cp $H/amzn/fix-patch-lines $H/amzn/mkl.sh $H/amzn/recount.py $W/
cp $H/a3/linecheck_a3.py $W/
sed 's#python3 /work/linecheck.py#python3 /work/linecheck_a3.py#' $H/amzn/s48_amzn_one.sh > $W/s48_amzn_one.sh
[ "$(diff $H/amzn/s48_amzn_one.sh $W/s48_amzn_one.sh | grep -c '^[<>]')" = 2 ] || { st "recipe copy differs in more than the line-check path"; exit 1; }
st "start A3 amzn; linecheck_a3 $(sha256sum $W/linecheck_a3.py | cut -c1-16)"
one(){ p=$1
  docker run --rm -v $W:/work s26-builder bash /work/s48_amzn_one.sh "$p" > /dev/null 2>&1
  docker run --rm -v $W:/work s26-builder chmod -R a+rwX "/work/out/$p" > /dev/null 2>&1
  if tail -1 $W/out/$p/build.log | grep -q '^DONE'; then
    (cd $H && $PY s48_score.py $W/out/$p ~/s44/x86/$p/ref >> $H/results-census-a3build-frozen.jsonl 2>> $H/score-a3.err)
    (cd $H && $PY a2/s48_score_a2.py $W/out/$p ~/s44/x86/$p/ref >> $H/results-census-a3.jsonl 2>> $H/score-a3.err)
    st "$p scored: $(grep "\"pkg\": \"$p\"" $H/results-census-a3.jsonl | grep -o '"verdict": "[A-Z_]*"' | sort | uniq -c | tr '\n' ' ')"
  else st "$p build: $(tail -1 $W/out/$p/build.log)"; fi
}
for p in kernel-livepatch-6.1.49-69.116 kernel-livepatch-6.1.49-70.116 kernel-livepatch-6.1.52-71.125 \
         kernel-livepatch-6.1.55-75.123 kernel-livepatch-6.1.59-84.139; do
  while [ "$(jobs -rp | wc -l)" -ge 3 ]; do sleep 20; done
  one "$p" &
  sleep 3
done
wait
st "A3 amzn DONE"; touch $H/S48-a3-amzn-DONE
