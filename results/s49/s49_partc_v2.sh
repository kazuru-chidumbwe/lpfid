#!/bin/bash
# v2 (10 Nov): C-1 units from the deployed lab/s40/s40_units.txt (~/s49/bin); ~/s40/s40_units.txt on Testbed B
# holds only the two 24.03 x86-64 rows. Otherwise identical to s49_partc.sh.
# S49 Part C (internal/S49-PREREG-2026-11-07.md). Two lanes, run in parallel, detached:
#   setsid nohup bash ~/s49/bin/s49_partc.sh c1 > ~/s49/c1/run.out 2>&1 &
#   setsid nohup bash ~/s49/bin/s49_partc.sh c2 > ~/s49/c2/run.out 2>&1 &
# C-1: the seven AArch64 units of lab/s40/s40_units.txt plus 22.03-SP4 ACC-1-6 AArch64, in the s49 arm64 openEuler
#      images (qemu-user; OS-repository gcc for 4.19 and 5.10, release image for 24.03), recipe s48_oe_one.sh
#      unchanged, scored by s48_score_a2.py with scope_diff_s49.py in place of scope_diff_a2.py (the AArch64 variant
#      that passed the regression control), PYTHONHASHSEED=0.
# C-2: x86-64 22.03-SP4 ACC-1-1 to ACC-1-5, image s40-openeuler-22.03-lts-sp4-osgcc (as S48), recipe unchanged,
#      scored by the frozen s48_score_a2.py, PYTHONHASHSEED=0.
# No reference build exists for these units (the S40 AArch64 references were on the Graviton host), so C2 reports
# "no reference dir"; C1 and C4 run. Results: ~/s49/<lane>/results.jsonl, STATUS, <LANE>-DONE. Restartable.
set -u
LANE=$1; H=~/s49; L=$H/$LANE; W=$L/work; mkdir -p $W
PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python; export PYTHONHASHSEED=0
RES=$L/results.jsonl
st(){ echo "[$(date -u +%FT%TZ)] $LANE: $*" >> $L/STATUS; }
# the S48 recipe files, checked against the S48 freeze
(cd ~/s48 && sha256sum -c --quiet <(grep -E ' (s48_oe_one.sh|recount.py|mkl.sh|linecheck.py)$' FREEZE.sha256)) \
  || { st "STOP: S48 recipe files differ from the S48 freeze"; exit 1; }
cp ~/s48/s48_oe_one.sh ~/s48/recount.py ~/s48/mkl.sh ~/s48/linecheck.py $W/; cp ~/s48/amzn/fix-patch-lines $W/
SC=$H/bin/s48_score_a2.py
if [ $LANE = c1 ]; then
  # scorer: the frozen A2 scorer with the AArch64 tool variant substituted, nothing else
  SC=$H/bin/s49_score_c1.py
  sed 's/scope_diff_a2/scope_diff_s49/g' $H/bin/s48_score_a2.py > $SC
  [ "$(diff <(sed 's/scope_diff_a2/scope_diff_s49/g' $H/bin/s48_score_a2.py) $SC | wc -l)" = 0 ] || { st "STOP: scorer"; exit 1; }
  # 22.03-SP1 arm64 image: S40 kept no SP1 Dockerfile; the S40 Dockerfiles differ only in their FROM line
  if ! docker image inspect s49-openeuler-22.03-lts-sp1-osgcc-arm64 >/dev/null 2>&1; then
    cd $H/c1
    sed "1s#.*#FROM openeuler-22.03-lts-sp1-arm64:latest#" ~/s40/Dockerfile.openEuler-22.03-LTS-SP2 > Dockerfile.openEuler-22.03-LTS-SP1.arm64
    docker build --platform linux/arm64 -q -t s49-openeuler-22.03-lts-sp1-arm64 -f Dockerfile.openEuler-22.03-LTS-SP1.arm64 . > build.openEuler-22.03-LTS-SP1.log 2>&1 \
      && printf 'FROM s49-openeuler-22.03-lts-sp1-arm64\nRUN dnf -y --allowerasing --disablerepo="update*" distro-sync gcc cpp libgcc libgomp libstdc++ 2>&1 | tail -3; rpm -q gcc\n' > Dockerfile.openEuler-22.03-LTS-SP1.osgcc.arm64 \
      && docker build --platform linux/arm64 -q -t s49-openeuler-22.03-lts-sp1-osgcc-arm64 -f Dockerfile.openEuler-22.03-LTS-SP1.osgcc.arm64 . >> build.openEuler-22.03-LTS-SP1.log 2>&1 \
      && st "SP1 arm64 image: $(docker run --rm --platform linux/arm64 s49-openeuler-22.03-lts-sp1-osgcc-arm64 bash -c 'uname -m; gcc --version | head -1' | tr '\n' ' ')" \
      || st "SP1 arm64 image BUILD_FAIL"
  fi
  grep -v '^#' $H/bin/s40_units.txt | awk '$2=="aarch64"' > $L/units.txt
  grep -q 'kernel-5.10.0-216.0.0.115.oe2203sp4-ACC-1-6' $L/units.txt \
    || echo "openEuler-22.03-LTS-SP4 aarch64 kernel-5.10.0-216.0.0.115.oe2203sp4-ACC-1-6" >> $L/units.txt
else
  : > $L/units.txt
  for n in 1 2 3 4 5; do echo "openEuler-22.03-LTS-SP4 x86_64 kernel-5.10.0-216.0.0.115.oe2203sp4-ACC-1-$n" >> $L/units.txt; done
fi
st "start: $(wc -l < $L/units.txt) units; scorer $(sha256sum $SC | cut -c1-16); recipe $(sha256sum $W/s48_oe_one.sh | cut -c1-16)"
while read REL A TAG; do
  lc=$(echo "$REL" | tr A-Z a-z)
  if [ $A = aarch64 ]; then img=s49-$lc-osgcc-arm64; case $REL in *24.03*) img=s49-$lc-arm64;; esac; plat="--platform linux/arm64"
  else img=s40-$lc-osgcc; case $REL in *24.03*) img=s40-$lc;; esac; plat=""; fi
  O=$W/s48/$TAG.$A
  grep -q "\"pkg\": \"$TAG.$A\"" $RES 2>/dev/null && continue
  if [ ! -e $O/PKG-DONE ]; then
    st "$TAG.$A build in $img"
    # a download that fails (network) is retried, up to three attempts; any other failure is final
    for try in 1 2 3; do
      docker run --rm $plat -v $W:/work "$img" bash /work/s48_oe_one.sh "$TAG" "$A" "https://repo.openeuler.org/$REL" > $W/run.$TAG.$A.log 2>&1
      tail -1 $W/run.$TAG.$A.log | grep -qE '(mod|src)-dl-fail$' || break
      st "$TAG.$A download failed (attempt $try): $(tail -1 $W/run.$TAG.$A.log | sed 's/.*S40 //')"
    done
  fi
  if [ ! -e $O/PKG-DONE ]; then
    echo "{\"pkg\": \"$TAG.$A\", \"verdict\": \"REFBUILD_FAIL\", \"why\": \"$(grep 'S40 ' $W/run.$TAG.$A.log | tail -1 | tr -d '"')\"}" >> $RES
  else
    cp $W/run.$TAG.$A.log $O/build.log 2>/dev/null
    $PY $SC $O $L/no-reference --pair single >> $RES 2>> $L/score.err
  fi
  st "$TAG.$A: $(grep "\"pkg\": \"$TAG.$A\"" $RES | grep -o '"verdict": "[A-Z_]*"' | sort | uniq -c | tr '\n' ' ')"
done < $L/units.txt
st "$LANE DONE"; touch $L/$(echo $LANE | tr a-z A-Z)-DONE
