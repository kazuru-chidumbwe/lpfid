#!/bin/bash
# LPFid S52 part B (internal/S52-PREREG-2026-11-17.md, Atlas 92f32e7d): scope check of the openEuler 22.03-SP4 AArch64
# builds ACC-1-3 and ACC-1-4, with ACC-1-6 as the regression control, by the S49 C-1 lane unchanged (lab/s49/s49_partc_v2.sh
# c1), on Testbed D lane 2. arm64 image rebuilt as lab/s49/images.sh does for 22.03-LTS-SP4.
# Out ~/lane2/lpfid/s49/c1 (results.jsonl, STATUS), flag ~/lane2/lpfid/S52B-DONE.
set -u
H=~/lane2/lpfid/s49; L=$H/c1; W=$L/work; mkdir -p $W; rm -f ~/lane2/lpfid/S52B-DONE
PY=~/lane2/lpfid/venv/lpfid-oracle-v11/bin/python; export PYTHONHASHSEED=0
RES=$L/results.jsonl
st(){ echo "[$(date -u +%FT%TZ)] c1: $*" >> $L/STATUS; }
S48=~/lane2/lpfid/s48
(cd $S48 && sha256sum -c --quiet <(grep -E ' (s48_oe_one.sh|recount.py|mkl.sh|linecheck.py)$' FREEZE.sha256)) \
  || { st "STOP: S48 recipe files differ from the S48 freeze"; exit 1; }
cp $S48/s48_oe_one.sh $S48/recount.py $S48/mkl.sh $S48/linecheck.py $W/; cp $S48/amzn/fix-patch-lines $W/
SC=$H/bin/s49_score_c1.py
sed 's/scope_diff_a2/scope_diff_s49/g' $H/bin/s48_score_a2.py > $SC
[ "$(diff <(sed 's/scope_diff_a2/scope_diff_s49/g' $H/bin/s48_score_a2.py) $SC | wc -l)" = 0 ] || { st "STOP: scorer"; exit 1; }
st "scorer $(sha256sum $SC | cut -c1-16), scope_diff_s49 $(sha256sum $H/bin/scope_diff_s49.py | cut -c1-16), recipe $(sha256sum $W/s48_oe_one.sh | cut -c1-16)"
# Network: Testbed D reaches the internet only through the local proxy, so containers use the host network and
# the proxy variables (build arguments for the image, environment for the recipe); nothing else differs.
# image, as lab/s49/images.sh for openEuler-22.03-LTS-SP4
REL=openEuler-22.03-LTS-SP4; lc=openeuler-22.03-lts-sp4; base=$lc-arm64:latest; cd $L
if ! docker image inspect s49-$lc-osgcc-arm64 >/dev/null 2>&1; then
  if ! docker image inspect $base >/dev/null 2>&1; then
    curl -sfL -x socks5h://127.0.0.1:1080 -o img.tar.xz https://repo.openeuler.org/$REL/docker_img/aarch64/openEuler-docker.aarch64.tar.xz || { st "IMG_DL_FAIL"; exit 1; }
    st "base image tar $(sha256sum img.tar.xz | cut -c1-16)"
    id=$(docker load -i img.tar.xz | grep -o "Loaded image.*" | sed "s/Loaded image[^:]*: //"); docker tag "$id" $base; rm -f img.tar.xz
  fi
  sed "1s#.*#FROM $base#" ~/lane2/lpfid/s40/Dockerfile.$REL > Dockerfile.$REL.arm64
  docker build --network host --build-arg http_proxy=http://127.0.0.1:8118 --build-arg https_proxy=http://127.0.0.1:8118 --platform linux/arm64 -q -t s49-$lc-arm64 -f Dockerfile.$REL.arm64 . > build.$REL.log 2>&1 || { st "BUILD_FAIL"; exit 1; }
  printf "FROM s49-$lc-arm64\nRUN dnf -y --allowerasing --disablerepo=\"update*\" distro-sync gcc cpp libgcc libgomp libstdc++ 2>&1 | tail -3; rpm -q gcc\n" > Dockerfile.$REL.osgcc.arm64
  docker build --network host --build-arg http_proxy=http://127.0.0.1:8118 --build-arg https_proxy=http://127.0.0.1:8118 --platform linux/arm64 -q -t s49-$lc-osgcc-arm64 -f Dockerfile.$REL.osgcc.arm64 . >> build.$REL.log 2>&1 || { st "OSGCC_FAIL"; exit 1; }
fi
st "image: $(docker run --rm --platform linux/arm64 s49-$lc-osgcc-arm64 bash -c 'uname -m; gcc --version | head -1' | tr '\n' ' ')"
printf '%s\n' "$REL aarch64 kernel-5.10.0-216.0.0.115.oe2203sp4-ACC-1-6" "$REL aarch64 kernel-5.10.0-216.0.0.115.oe2203sp4-ACC-1-3" \
  "$REL aarch64 kernel-5.10.0-216.0.0.115.oe2203sp4-ACC-1-4" > $L/units.txt
st "start: $(wc -l < $L/units.txt) units (ACC-1-6 control first)"
while read REL A TAG; do
  img=s49-$lc-osgcc-arm64; plat="--platform linux/arm64"
  O=$W/s48/$TAG.$A
  grep -q "\"pkg\": \"$TAG.$A\"" $RES 2>/dev/null && continue
  if [ ! -e $O/PKG-DONE ]; then
    st "$TAG.$A build in $img"
    for try in 1 2 3; do
      docker run --rm $plat --network host -e http_proxy=http://127.0.0.1:8118 -e https_proxy=http://127.0.0.1:8118 -v $W:/work "$img" \
        bash /work/s48_oe_one.sh "$TAG" "$A" "https://repo.openeuler.org/$REL" > $W/run.$TAG.$A.log 2>&1
      tail -1 $W/run.$TAG.$A.log | grep -qE '(mod|src)-dl-fail$' || break
      st "$TAG.$A download failed (attempt $try): $(tail -1 $W/run.$TAG.$A.log | sed 's/.*S40 //')"
    done
  fi
  if [ ! -e $O/PKG-DONE ]; then
    echo "{\"pkg\": \"$TAG.$A\", \"verdict\": \"REFBUILD_FAIL\", \"why\": \"$(grep 'S40 ' $W/run.$TAG.$A.log | tail -1 | tr -d '"')\"}" >> $RES
  else
    cp $W/run.$TAG.$A.log $O/build.log 2>/dev/null
    (cd $H/bin && $PY $SC $O $L/no-reference --pair single >> $RES 2>> $L/score.err)
  fi
  st "$TAG.$A: $(grep "\"pkg\": \"$TAG.$A\"" $RES | grep -o '"verdict": "[A-Z_]*"' | sort | uniq -c | tr '\n' ' ')"
done < $L/units.txt
st "c1 DONE"; touch ~/lane2/lpfid/S52B-DONE
