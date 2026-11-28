#!/bin/bash
# S51 Part H runner, openEuler full history (Testbed B), detached:
#   setsid nohup nice -n 19 ionice -c3 bash ~/s51oe/s51_run_oe.sh > ~/s51oe/run.out 2>&1 < /dev/null &
# Frame: ~/s51oe/oe-hotpatch.txt (S51 frames.sh, 16 Nov). x86-64: every hotpatch built with the S48 openEuler recipe
# (lab/s48/s48_oe_one.sh, unchanged, in the S40 builder image of its release; 20.03-LTS-SP3 uses the 20.03-LTS-SP4
# image, same gcc 7.3.0, banner match recorded) and scored with the frozen S48 A2 scorer (single mode), the S49
# precondition test and the S49 stale-binding scan. Units S48 already built are rescored from their outputs.
# AArch64: the shipped module only, for the stale-binding scan. Smoke gate on the first new x86-64 unit, then freeze.
set -u
W=~/s51oe; PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python; A2=~/s48/a2; B49=~/s49/bin
mkdir -p $W/s48 $W/arm; cd $W
st(){ echo "[$(date -u +%FT%TZ)] $*" >> $W/STATUS; }
cp ~/s48/s48_oe_one.sh ~/s48/oe/recount.py ~/s48/oe/mkl.sh ~/s48/oe/linecheck.py ~/s48/oe/fix-patch-lines $W/
img_of(){ r=$(echo "$1" | tr 'A-Z' 'a-z'); case $r in
  *20.03-lts-sp3) echo s40-openeuler-20.03-lts-sp4-osgcc;; *24.03*) echo s40-$r;; *) echo s40-$r-osgcc;; esac; }
score(){ T=$1; O=$2
  grep -q "\"pkg\": \"$T\"" results-oe.jsonl 2>/dev/null && return
  if [ ! -e $O/PKG-DONE ]; then echo "{\"pkg\": \"$T\", \"verdict\": \"NOT_SCORED\", \"why\": \"$(tail -1 $W/run.$T.log 2>/dev/null | tr -d '"')\"}" >> results-oe.jsonl; return; fi
  (cd $A2 && nice $PY s48_score_a2.py $O $W/no-reference --pair single | sed "s/\"pkg\": \"[^\"]*\"/\"pkg\": \"$T\"/" >> $W/results-oe.jsonl 2>> $W/score.err)
  (cd $B49 && $PY precond.py $O/all | sed "s/^{/{\"pkg\": \"$T\", /" >> $W/precond-oe.jsonl 2>> $W/precond.err)
  { echo "{\"pkg\": \"$T\", \"module_gcc\": \"$(readelf -p .comment $O/ko/*.ko 2>/dev/null | grep -oE 'GCC: .*' | head -1)\", \"ref_gcc\": \"$(find $O/all/O -name '*.o' | head -1 | xargs -r readelf -p .comment 2>/dev/null | grep -oE 'GCC: .*' | head -1)\"}"; } >> $W/gcc-oe.jsonl
}
stale_one(){ T=$1; L=$W/stale.lst; ls $2/*.ko > $L 2>/dev/null || return
  grep -q "\"pkg\": \"$T\"" stale-oe.jsonl 2>/dev/null || (cd $B49 && $PY stale_bind.py $L | sed "s/^{/{\"pkg\": \"$T\", /" >> $W/stale-oe.jsonl 2>> $W/stale.err); }
grep x86_64 oe-hotpatch.txt | while read REL A RPM; do T=${RPM#patch-}; T=${T%.x86_64.rpm}; echo "$REL $T"; done > units-x86.txt
st "start: $(wc -l < units-x86.txt) x86-64 units, $(grep -c aarch64 oe-hotpatch.txt) aarch64 modules"
one(){ REL=$1; T=$2; A=x86_64
  old=~/s48/oe/s48/$T.$A
  if [ -e $old/PKG-DONE ]; then O=$old; else
    O=$W/s48/$T.$A
    [ -e $O/PKG-DONE ] || docker run --rm -v $W:/work "$(img_of $REL)" bash /work/s48_oe_one.sh "$T" "$A" "https://repo.openeuler.org/$REL" > $W/run.$T.log 2>&1 < /dev/null
    cp $W/run.$T.log $O/build.log 2>/dev/null
  fi
  score "$T" $O; stale_one "$T" $O/ko
  st "$T: $(grep "\"pkg\": \"$T\"" results-oe.jsonl | grep -o '"verdict": "[A-Z_]*"' | sort | uniq -c | tr '\n' ' ')"
}
# smoke: first unit not built by S48
# (a unit whose source rpm is no longer published is NOT_SCORED with its cause, and the smoke moves to the next unit;
#  a unit that downloads but does not build stops the run)
ok=0
while read sREL sT; do
  [ -e ~/s48/oe/s48/$sT.x86_64/PKG-DONE ] && continue
  st "smoke: $sT"; one "$sREL" "$sT"
  if grep "\"pkg\": \"$sT\"" results-oe.jsonl | grep -q '"verdict": "SCOPE_'; then ok=1; break; fi
  grep -q -E 'src-dl-fail|src-404|mod-404|mod-dl-fail' run.$sT.log && { st "smoke unit $sT: source or module not published, next unit"; continue; }
  st "SMOKE FAILED: $(tail -1 run.$sT.log)"; touch SMOKE-FAILED; exit 1
done < <(cat units-x86.txt)
[ $ok = 1 ] || { st "SMOKE FAILED: no unit built"; touch SMOKE-FAILED; exit 1; }
sha256sum s48_oe_one.sh recount.py mkl.sh linecheck.py fix-patch-lines s51_run_oe.sh $A2/scope_diff_a2.py $A2/s48_score_a2.py \
  $B49/precond.py $B49/stale_bind.py > FREEZE.sha256
st "smoke passed; frozen $(sha256sum FREEZE.sha256 | cut -c1-16)"
while read REL T; do one "$REL" "$T"; done < units-x86.txt
# AArch64: shipped modules for the stale-binding scan
grep aarch64 oe-hotpatch.txt | while read REL A RPM; do T=${RPM#patch-}; T=${T%.aarch64.rpm}.aarch64; D=$W/arm/$T
  [ -n "$(ls $D/*.ko 2>/dev/null)" ] || { mkdir -p $D/x; curl -sfL -o $D/m.rpm "https://repo.openeuler.org/$REL/hotpatch_update/aarch64/Packages/$RPM" \
    && (cd $D/x && rpm2cpio ../m.rpm | cpio -idm --quiet 2>/dev/null); find $D/x -name '*.ko' -exec cp {} $D/ \; ; rm -rf $D/x $D/m.rpm; }
  stale_one "$T" $D
done
st "OE DONE: $(grep -o '"verdict": "[A-Z_]*"' results-oe.jsonl | sort | uniq -c | tr '\n' ' ') ; stale rows $(wc -l < stale-oe.jsonl)"
touch OE-DONE
