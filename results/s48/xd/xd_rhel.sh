#!/bin/bash
# S48 cross-distribution check, RHEL 10: RHEL's own klp-build, run as kpatch-patch.spec runs it (with_klp_build 1):
# the kernel tree prepared with rpmbuild -bp (S47 tree, copied), the release's klp-build-fixes/rhel-<rhel_ver> patches
# applied (Source20; .gitignore hunks dropped, as the spec's filterdiff does), RHEL's config with the release's
# CONFIG_LOCALVERSION, make prepare, then scripts/livepatch/klp-build on one synthetic patch at a time, with --debug
# for the cloning decisions. The original kernel is built once (-T keeps it; later patches start at step 2).
# Runs inside rhel10-builder (~/s47/work at /work). usage: xd_rhel.sh <phase: prep|build>
set -u
K=6.12.0-211.16.1.el10_2; REL=kpatch-patch-6_12_0-211_16_1-1-9.el10_2
X=/work/xd/linux; O=/work/xd/out; mkdir -p $O
case "$1" in
prep)
  exec > $O/prep.log 2>&1
  SRC=$(ls -d /work/kt/$K/BUILD/kernel-*/linux-*)
  rm -rf $X; cp -a "$SRC" $X; cd $X || exit 2
  mkdir -p /work/xd/srpm; (cd /work/xd/srpm && rpm2cpio /work/fetch/$REL/$REL.src.rpm | cpio -idm --quiet klp-build-fixes.tar.gz)
  tar -zxf /work/xd/srpm/klp-build-fixes.tar.gz
  RV=$(awk '$1 == "%define" && $2 == "rhel_ver" {print $3}' /work/fetch/$REL/src/kpatch-patch.spec)
  n=0; for p in klp-build-fixes/rhel-$RV/*.patch; do
    [ -e "$p" ] || continue
    python3 /work/xd/nogitignore.py "$p" | patch -p1 --no-backup-if-mismatch -s || { echo "FIX FAIL $p"; exit 1; }
    n=$((n + 1)); done
  echo "klp-build-fixes applied: $n"
  cp configs/kernel-6.12.0-x86_64.config .config
  ./scripts/config --set-str CONFIG_LOCALVERSION "-${K#*-}.x86_64"
  make -j"$(nproc)" prepare > $O/make-prepare.log 2>&1 || { tail -20 $O/make-prepare.log; echo PREPARE_FAIL; exit 1; }
  python3 /work/xd/mkpatches.py $X /work/xd/patches
  gcc --version | head -1
  echo PREP DONE;;
build)
  exec > $O/build.log 2>&1
  cd $X || exit 2
  S=""
  for p in /work/xd/patches/*.patch; do
    name=$(basename "$p" .patch); echo "== $name $(date -u +%T)"
    ./scripts/livepatch/klp-build -j"$(nproc)" --debug -T $S "$p" -o $O/$name.ko > $O/$name.log 2>&1
    echo "  rc=$?"; S="-S 2"
    tail -5 $O/$name.log | sed 's/^/  /'
  done
  echo BUILD DONE;;
esac
