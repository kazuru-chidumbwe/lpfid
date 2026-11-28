#!/bin/bash
# S48 runner for the cumulative distributions (Testbed B), detached: setsid nohup bash s48_run_single.sh <dist> &
#   rhel     14 modules, rhel10-builder (/work = ~/s47/work), references ~/s47/work/score/<R>/ref
#   oe       7 x86-64 units of lab/s40/s40_units.txt, the binding verdict's images (OS-repository gcc for 4.19 and
#            5.10, -osgcc; the release image for 24.03); /work = ~/s48/oe; references ~/s40/out-a3 or ~/s40/out
#   anolis   the S34 packages, container s34a7 (/work = ~/s34-anolis), references results-gcc44/<pkg>/refs
# One package at a time per distribution; scored with s48_score.py --pair single. Restartable like s48_run_amzn.sh.
set -u
H=~/s48; DIST=$1; RES=$H/results-$DIST.jsonl
PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python
st(){ echo "[$(date -u +%FT%TZ)] $*" >> $H/STATUS-$DIST; }
st "start $DIST; scope_diff $(sha256sum $H/scope_diff.py | cut -c1-16), recipe $(sha256sum $H/s48_${DIST}_one.sh | cut -c1-16)"
score(){ # <name> <out dir> <ref dir> <done test>
  if ! eval "$4"; then
    echo "{\"pkg\": \"$1\", \"verdict\": \"REFBUILD_FAIL\", \"why\": \"$(tail -1 $2/build.log 2>/dev/null | tr -d '"')\"}" >> $RES
    st "$1 build: $(tail -1 $2/build.log 2>/dev/null)"; return; fi
  grep -q "\"pkg\": \"$1\"" $RES 2>/dev/null || $PY $H/s48_score.py "$2" "$3" --pair single >> $RES 2>> $H/score-$DIST.err
  st "$1 scored: $(grep "\"pkg\": \"$1\"" $RES | grep -o '"verdict": "[A-Z_]*"' | sort | uniq -c | tr '\n' ' ')"
}
case $DIST in
  rhel)
    W=~/s47/work; mkdir -p $W/s48bin
    cp $H/s48_rhel_one.sh $H/recount.py $H/mkl.sh $H/linecheck.py $W/s48bin/
    for REL in $(ls $W/fetch); do
      R=${REL#kpatch-patch-}; R=${R%.el10_2}; O=$W/s48/$R
      tail -1 $O/build.log 2>/dev/null | grep -q '^DONE' || docker exec rhel10-builder bash /work/s48bin/s48_rhel_one.sh "$REL"
      docker exec rhel10-builder chmod -R a+rwX /work/s48 >/dev/null 2>&1
      grep -q '^NO_MODULE' $O/build.log 2>/dev/null && { st "$R no module"; continue; }
      score "$R" $O $W/score/$R/ref "tail -1 $O/build.log | grep -q '^DONE'"
    done;;
  oe)
    W=$H/oe; mkdir -p $W
    cp $H/s48_oe_one.sh $H/recount.py $H/mkl.sh $H/linecheck.py $W/; cp $H/amzn/fix-patch-lines $W/
    grep -v '^#' $H/s40_units.txt | awk '$2=="x86_64"' | while read REL A TAG; do
      base=s40-$(echo "$REL" | tr 'A-Z' 'a-z'); img=$base-osgcc; ref=~/s40/out-a3/$TAG.$A/ref
      case $REL in *24.03*) img=$base; ref=~/s40/out/$TAG.$A/ref;; esac
      O=$W/s48/$TAG.$A
      [ -e $O/PKG-DONE ] || docker run --rm -v $W:/work "$img" bash /work/s48_oe_one.sh "$TAG" "$A" "https://repo.openeuler.org/$REL" > $W/run.$TAG.log 2>&1
      cp $W/run.$TAG.log $O/build.log 2>/dev/null
      score "$TAG.$A" $O $ref "[ -e $O/PKG-DONE ]"
    done;;
  anolis)
    W=~/s34-anolis; mkdir -p $W/s48bin
    cp $H/s48_anolis_one.sh $H/recount.py $H/mkl.sh $H/linecheck.py $W/s48bin/; cp $H/amzn/fix-patch-lines $W/s48bin/
    docker start s34a7 >/dev/null
    for P in $(ls $W/unpack); do
      O=$W/s48/$P
      tail -1 $O/build.log 2>/dev/null | grep -q '^DONE' || docker exec s34a7 bash /work/s48bin/s48_anolis_one.sh "$P"
      docker exec s34a7 chmod -R a+rwX /work/s48 >/dev/null 2>&1
      grep -qE '^(NO_MODULE_OR_PATCH|NO_TREE)' $O/build.log 2>/dev/null && { echo "{\"pkg\": \"$P\", \"verdict\": \"$(grep -oE '^(NO_MODULE_OR_PATCH|NO_TREE)' $O/build.log)\"}" >> $RES; st "$P $(tail -1 $O/build.log)"; continue; }
      score "$P" $O $W/results-gcc44/$P/refs "tail -1 $O/build.log | grep -q '^DONE'"
    done;;
esac
st "$DIST DONE"; touch $H/S48-$DIST-DONE
