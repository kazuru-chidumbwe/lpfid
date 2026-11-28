#!/bin/bash
# S48 addendum A2: rescore finished evaluation sets with scope_diff_a2.py (scoring only, the frozen builds are reused).
# usage: rescore_a2.sh <set>...   (heldout census rhel oe anolis); output results-<set>-a2.jsonl beside the frozen ones
set -u
H=~/s48; A=$H/a2; PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python
st(){ echo "[$(date -u +%FT%TZ)] $*" >> $H/STATUS-a2; }
for S in "$@"; do
  RES=$H/results-$S-a2.jsonl; : > $RES
  st "rescore $S; scope_diff_a2 $(sha256sum $A/scope_diff_a2.py | cut -c1-16)"
  for p in $($PY -c "import json,sys
seen=[]
for l in open(sys.argv[1]):
    r=json.loads(l)
    if r.get('verdict') in ('SCOPE_COMPLETE','SCOPE_CANDIDATE','PARTIAL_HEADER') and r['pkg'] not in seen: seen.append(r['pkg'])
print(' '.join(seen))" $H/results-$S.jsonl); do
    case $S in
      heldout) D=$H/amzn/out/$p; R=~/s43/x86/$p/ref; X=;;
      census)  D=$H/amzn/out/$p; R=~/s44/x86/$p/ref; X=;;
      rhel)    D=~/s47/work/s48/$p; R=~/s47/work/score/$p/ref; X="--pair single";;
      oe)      D=$H/oe/s48/$p; R=~/s40/out-a3/$p/ref; case $p in *oe2403*) R=~/s40/out/$p/ref;; esac; X="--pair single";;
      anolis)  D=~/s34-anolis/s48/$p; R=~/s34-anolis/results-gcc44/$p/refs; X="--pair single";;
    esac
    (cd $A && nice $PY s48_score_a2.py $D $R $X >> $RES 2>> $H/score-$S-a2.err)
  done
  st "rescore $S done: $(grep -o '"verdict": "[A-Z_]*"' $RES | sort | uniq -c | tr '\n' ' ')"
done
