#!/bin/bash
# S48 recipe smoke test before the freeze: one btrfs design package (Amazon, scored: design set) and one package per
# cumulative distribution (build status only, no scoring).
H=~/s48; L=$H/smoke; rm -rf $L; mkdir -p $L
W=~/s47/work; mkdir -p $W/s48bin; cp $H/s48_rhel_one.sh $H/recount.py $H/mkl.sh $H/linecheck.py $W/s48bin/
O=$H/oe; mkdir -p $O; cp $H/s48_oe_one.sh $H/recount.py $H/mkl.sh $H/linecheck.py $H/amzn/fix-patch-lines $O/
A=~/s34-anolis; mkdir -p $A/s48bin; cp $H/s48_anolis_one.sh $H/recount.py $H/mkl.sh $H/linecheck.py $H/amzn/fix-patch-lines $A/s48bin/
docker exec rhel10-builder rm -rf /work/s48 /work/s48tmp
docker run --rm -v $O:/work s40-openeuler-24.03-lts rm -rf /work/s48
docker exec s34a7 rm -rf /work/s48 /work/s48tmp
p=kernel-livepatch-6.1.128-136.201; echo $p > $H/list-smokeamzn.txt
docker run --rm -v $H/amzn:/work s26-builder rm -rf /work/out/$p
rm -f $H/results-smokeamzn.jsonl $H/STATUS-smokeamzn $H/S48-smokeamzn-DONE
( bash $H/s48_run_amzn.sh $H/list-smokeamzn.txt ~/s26/results smokeamzn /keep; echo amzn-exit $? ) > $L/amzn.out 2>&1 &
( docker exec rhel10-builder bash /work/s48bin/s48_rhel_one.sh kpatch-patch-6_12_0-211_16_1-1-1.el10_2; echo rhel-exit $? ) > $L/rhel.out 2>&1 &
( docker run --rm -v $O:/work s40-openeuler-24.03-lts bash /work/s48_oe_one.sh kernel-6.6.0-28.0.0.34.oe2403-ACC-1-7 x86_64 https://repo.openeuler.org/openEuler-24.03-LTS; echo oe-exit $? ) > $L/oe.out 2>&1 &
( P=$(ls $A/unpack | head -1); docker exec s34a7 bash /work/s48bin/s48_anolis_one.sh "$P"; echo "anolis-exit $? $P" ) > $L/anolis.out 2>&1 &
wait; touch $L/SMOKE-DONE
