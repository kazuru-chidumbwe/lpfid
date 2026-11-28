#!/bin/bash
# S51 Part H, openEuler full history: RESUME after the Testbed B disk-full incident of 16 Nov 2026 (17:54 UTC).
# Unattended run 16 Nov night. The first run (s51_run_oe.sh, frozen f05fa9367913a876) scored 28 units cleanly up to
# kernel-5.10.0-153.12.0.92.oe2203sp2-ACC-1-2; from 17:54 UTC the disk was full, the 29th row was cut mid-line, every
# later unit failed in seconds while its container kept running (about 30 at once), and OE-DONE was touched without
# a result. That tail is archived in ~/s51oe/void-enospc-2026-11-16/ and is not used.
# This script changes orchestration only: build recipe, scorer, precondition test and stale-binding scan are the
# frozen files (hashes verified against FREEZE.sha256 before any work). Changes: (1) disk guard: no unit starts while
# / has less than 40 GB free, and the run stops with DISK-STOP below 15 GB; (2) at most 2 units at once (two serial
# workers on an interleaved split, and a check that no more than 2 s40 containers run); (3) the smoke gate is not
# repeated (passed and frozen 16 Nov 08:59 UTC).
#   setsid nohup nice -n 19 ionice -c3 bash ~/s51oe/s51_run_oe_resume.sh > ~/s51oe/resume.out 2>&1 < /dev/null &
# Progress ~/s51oe/STATUS (lines tagged R), flag ~/s51oe/OE-DONE (written only after the AArch64 scan).
set -u
W=~/s51oe; PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python; A2=~/s48/a2; B49=~/s49/bin
cd $W
st(){ echo "[$(date -u +%FT%TZ)] R $*" >> $W/STATUS; }
echo $$ > $W/resume.pid
# verify the frozen files (the first line of FREEZE.sha256 list includes s51_run_oe.sh, unchanged)
sha256sum -c --quiet FREEZE.sha256 || { st "FREEZE MISMATCH, stop"; touch $W/RESUME-FAILED; exit 1; }
img_of(){ r=$(echo "$1" | tr 'A-Z' 'a-z'); case $r in
  *20.03-lts-sp3) echo s40-openeuler-20.03-lts-sp4-osgcc;; *24.03*) echo s40-$r;; *) echo s40-$r-osgcc;; esac; }
freegb(){ df -BG --output=avail / | tail -1 | tr -dc 0-9; }
guard(){ while :; do f=$(freegb)
    if [ "$f" -lt 15 ]; then st "DISK-STOP: ${f} GB free"; touch $W/DISK-STOP; exit 2; fi
    [ -e $W/DISK-STOP ] && exit 2
    n=$(docker ps --format '{{.Image}}' | grep -c '^s40-' || true)
    [ "$f" -ge 40 ] && [ "$n" -lt 2 ] && return
    sleep 60; done; }
score(){ T=$1; O=$2
  grep -q "\"pkg\": \"$T\"" results-oe.jsonl 2>/dev/null && return
  if [ ! -e $O/PKG-DONE ]; then echo "{\"pkg\": \"$T\", \"verdict\": \"NOT_SCORED\", \"why\": \"$(tail -1 $W/run.$T.log 2>/dev/null | tr -d '"')\"}" >> results-oe.jsonl; return; fi
  r=$(cd $A2 && nice $PY s48_score_a2.py $O $W/no-reference --pair single 2>> $W/score.err | sed "s/\"pkg\": \"[^\"]*\"/\"pkg\": \"$T\"/")
  p=$(cd $B49 && $PY precond.py $O/all 2>> $W/precond.err | sed "s/^{/{\"pkg\": \"$T\", /")
  g="{\"pkg\": \"$T\", \"module_gcc\": \"$(readelf -p .comment $O/ko/*.ko 2>/dev/null | grep -oE 'GCC: .*' | head -1)\", \"ref_gcc\": \"$(find $O/all/O -name '*.o' | head -1 | xargs -r readelf -p .comment 2>/dev/null | grep -oE 'GCC: .*' | head -1)\"}"
  ( flock 9; echo "$r" >> $W/results-oe.jsonl; [ -n "$p" ] && echo "$p" >> $W/precond-oe.jsonl; echo "$g" >> $W/gcc-oe.jsonl ) 9> $W/.lock
}
stale_one(){ T=$1; L=$W/stale.$T.lst; ls $2/*.ko > $L 2>/dev/null || return
  grep -q "\"pkg\": \"$T\"" stale-oe.jsonl 2>/dev/null && return
  s=$(cd $B49 && $PY stale_bind.py $L 2>> $W/stale.err | sed "s/^{/{\"pkg\": \"$T\", /")
  ( flock 9; [ -n "$s" ] && echo "$s" >> $W/stale-oe.jsonl ) 9> $W/.lock; rm -f $L; }
one(){ REL=$1; T=$2; A=x86_64
  old=~/s48/oe/s48/$T.$A
  if [ -e $old/PKG-DONE ]; then O=$old; else
    O=$W/s48/$T.$A
    if [ ! -e $O/PKG-DONE ]; then guard
      docker run --rm -v $W:/work "$(img_of $REL)" bash /work/s48_oe_one.sh "$T" "$A" "https://repo.openeuler.org/$REL" > $W/run.$T.log 2>&1 < /dev/null
    fi
    cp $W/run.$T.log $O/build.log 2>/dev/null
  fi
  score "$T" $O; stale_one "$T" $O/ko
  st "$T: $(grep "\"pkg\": \"$T\"" results-oe.jsonl | grep -o '"verdict": "[A-Z_]*"' | sort | uniq -c | tr '\n' ' ')"
}
todo=$W/units-todo.txt
while read REL T; do grep -q "\"pkg\": \"$T\"" results-oe.jsonl || echo "$REL $T"; done < units-x86.txt > $todo
st "resume: $(wc -l < $todo) x86-64 units left, 2 workers, disk $(freegb) GB free"
worker(){ k=$1; i=0
  while read REL T; do
    if [ $((i % 2)) -eq $k ]; then one "$REL" "$T"; fi; i=$((i+1))
  done < $todo
  touch $W/worker$k.done; }
worker 0 & sleep 90; worker 1 & wait
[ -e $W/DISK-STOP ] && exit 2
grep aarch64 oe-hotpatch.txt | while read REL A RPM; do T=${RPM#patch-}; T=${T%.aarch64.rpm}.aarch64; D=$W/arm/$T
  [ -n "$(ls $D/*.ko 2>/dev/null)" ] || { mkdir -p $D/x; curl -sfL -o $D/m.rpm "https://repo.openeuler.org/$REL/hotpatch_update/aarch64/Packages/$RPM" \
    && (cd $D/x && rpm2cpio ../m.rpm | cpio -idm --quiet 2>/dev/null); find $D/x -name '*.ko' -exec cp {} $D/ \; ; rm -rf $D/x $D/m.rpm; }
  stale_one "$T" $D
done
st "OE DONE: $(grep -o '"verdict": "[A-Z_]*"' results-oe.jsonl | sort | uniq -c | tr '\n' ' ') ; stale rows $(wc -l < stale-oe.jsonl); arm modules $(ls $W/arm/*/*.ko 2>/dev/null | wc -l)"
touch OE-DONE
