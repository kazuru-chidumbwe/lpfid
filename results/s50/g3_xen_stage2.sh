#!/bin/bash
# S50 Part G3 stage 2 (internal/S50-PREREG-2026-11-15.md): livepatch-build-tools 655ee93 on Xen 4.20.0.
# Two patches to xen/common/rangeset.c, each built with livepatch-build in its own copy of the stage-1 tree:
#   part: rangeset_contains_range body after the NULL check (GCC puts it in rangeset_contains_range.part.0);
#         semantically null (find_range already returns x with x->s <= s), code changes.
#   ctl:  control, rangeset_is_empty (an ordinary function).
# Per patch: create-diff-object debug log (changed functions), and the relocations of .livepatch.funcs in the
# output (which old functions the patch replaces). Affected = part patch changes the clone and no entry names it.
# Detached on Testbed B: setsid nohup nice -n 19 bash ~/s50/g/g3_xen_stage2.sh > ~/s50/g/xen/stage2.out 2>&1 < /dev/null &
set -uo pipefail
X=~/s50/g/xen; cd $X
st(){ echo "[$(date -u +%FT%TZ)] $*" >> $X/progress; }
rm -f STAGE2-DONE
mkdir -p s2
# patches generated with diff from the pristine file (livepatch-build applies them without fuzz)
mkdir -p s2/gen/a/xen/common s2/gen/b/xen/common
tar xzf xen-4.20.0.tar.gz -O xen-4.20.0/xen/common/rangeset.c > s2/gen/a/xen/common/rangeset.c
gen(){ # $1 name, $2 sed expression
  sed "$2" s2/gen/a/xen/common/rangeset.c > s2/gen/b/xen/common/rangeset.c
  (cd s2/gen && diff -u a/xen/common/rangeset.c b/xen/common/rangeset.c > ../$1.patch)
  [ -s s2/$1.patch ] || st "stage2 $1 EMPTY_PATCH"
}
gen part 's/^    contains = (x \&\& (x->e >= e));$/    contains = (x \&\& (x->e >= e) \&\& (x->s <= s));/'
gen ctl 's/^    return ((r == NULL) || list_empty(\&r->range_list));$/    return ((r == NULL) || (list_empty(\&r->range_list) \&\& r->nr_ranges == 0));/'
BID=$(readelf -n xen-syms.orig | sed -n 's/.*Build ID: //p')
for p in part ctl; do
  st "stage2 $p start"
  rm -rf s2/src-$p s2/out-$p; mkdir -p s2/src-$p
  tar xzf xen-4.20.0.tar.gz -C s2/src-$p
  cp xen-4.20.0/xen/.config s2/src-$p/xen-4.20.0/xen/.config
  (cd s2/src-$p/xen-4.20.0 && patch -p1 -F0 --dry-run < ../../$p.patch > ../../$p.dryrun 2>&1) || { st "stage2 $p PATCH_FAIL"; continue; }
  docker run --rm -v $X:/x s50-xen bash -c "
    cd /x/s2 && /x/livepatch-build-tools/livepatch-build -s /x/s2/src-$p/xen-4.20.0 -p /x/s2/$p.patch \
      -c /x/s2/src-$p/xen-4.20.0/xen/.config -o /x/s2/out-$p -j12 -d --depends $BID --xen-depends $BID \
      > /x/s2/$p.build.log 2>&1; echo RC=\$? >> /x/s2/$p.build.log
    cd /x/s2/out-$p 2>/dev/null || exit 0
    for f in *.livepatch; do
      echo \"== \$f\"; readelf -SW \$f | grep -E 'livepatch'; readelf -rW \$f | sed -n '/.rela.livepatch.funcs/,/^$/p'
    done > /x/s2/$p.funcs.txt 2>&1
    grep -E 'changed|new|CHANGED|NEW' /x/s2/out-$p/create-diff-object.log > /x/s2/$p.changed.txt 2>&1 || true
  " >> stage2.out 2>&1
  st "stage2 $p done: $(tail -1 s2/$p.build.log)"
done
touch STAGE2-DONE
