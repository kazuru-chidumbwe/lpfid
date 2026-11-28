#!/usr/bin/env bash
# S50 Parts R and G4 (internal/S50-PREREG-2026-11-15.md + addendum 16 Nov): build every create-diff-object variant.
#   base           kpatch v0.9.11
#   v0.9.10        upstream v0.9.10 (CentOS Stream 9 kpatch-0.9.10-21: its 4 patches touch no kpatch-build C file)
#   oe-0.9.9-19    upstream v0.9.9 + src-openEuler kpatch patches in spec order (x86_64 branch of the spec)
#   rev-<c>        v0.9.11 with `git revert --no-commit c` (the 10 clean reverts)
#   pair-<c>/fix, pair-<c>/parent   kpatch at c and at c^ (22 NO_REVERT + 2 fixed after v0.9.11)
# Build rule: the tree's own Makefile in kpatch-build/; if it fails, one rebuild with CC=gcc-noerror (gcc ... -Wno-error);
# otherwise NO_BUILD. No source change. Writes ~/s50/tools/BUILD.tsv and ~/s50/tools/TOOLS-DONE.
# Detached: setsid nohup bash ~/s50/bin/s50_tools.sh > ~/s50/tools/run.out 2>&1 < /dev/null &
set -uo pipefail
T=~/s50/tools; G=~/s50/kpatch-git; OE=~/s50/oe-kpatch; W=~/s50/trees
mkdir -p $T $W; rm -f $T/TOOLS-DONE; : > $T/BUILD.tsv
echo $$ > $T/pid
cat > ~/s50/bin/gcc-noerror <<'EOF'
#!/bin/sh
exec gcc "$@" -Wno-error
EOF
chmod +x ~/s50/bin/gcc-noerror
st(){ echo "[$(date -u +%FT%TZ)] $*" >> $T/progress; }
[ -d $G/.git ] || git clone -q https://github.com/dynup/kpatch.git $G
[ -d $OE/.git ] || git clone -q https://gitee.com/src-openeuler/kpatch.git $OE
st "kpatch HEAD $(git -C $G rev-parse --short HEAD); oe $(git -C $OE rev-parse --short HEAD)"

build() {   # id tree-dir
  local id=$1 d=$2 how=plain
  mkdir -p "$(dirname $T/$id.build.log)"
  if ! make -C $d/kpatch-build -j8 > $T/$id.build.log 2>&1; then
    make -C $d/kpatch-build clean >/dev/null 2>&1
    how=noerror
    if ! make -C $d/kpatch-build -j8 CC=$HOME/s50/bin/gcc-noerror >> $T/$id.build.log 2>&1; then
      printf '%s\tNO_BUILD\t-\n' $id >> $T/BUILD.tsv; st "$id NO_BUILD"; return; fi
  fi
  mkdir -p $T/$id
  for b in create-diff-object create-klp-module create-kpatch-module; do
    [ -f $d/kpatch-build/$b ] && cp $d/kpatch-build/$b $T/$id/
  done
  printf '%s\tOK\t%s\t%s\n' $id $how "$(sha256sum $T/$id/create-diff-object | cut -c1-16)" >> $T/BUILD.tsv
  st "$id OK ($how)"
}

tree_at() {  # dir ref
  rm -rf $1; git -C $G worktree prune; git -C $G worktree add -q --detach $1 $2
}

tree_at $W/base v0.9.11; build base $W/base
tree_at $W/v0.9.10 v0.9.10; build v0.9.10 $W/v0.9.10

# openEuler: v0.9.9 + Patch lines of kpatch.spec in order, x86_64 branch (skip %ifarch sw_64 block)
tree_at $W/oe v0.9.9
awk '/^%ifarch sw_64/{s=1;next} /^%else/{if(s){s=0;next}} /^%endif/{s=0;next} !s && /^Patch[0-9]+:/{sub(/^Patch[0-9]+:[ \t]*/,"");print}' \
  $OE/kpatch.spec > $T/oe-patches.txt
oeok=1
while read p; do
  if ! git -C $W/oe apply --whitespace=nowarn $OE/$p 2>> $T/oe-apply.log; then
    if ! patch -d $W/oe -p1 --forward -s < $OE/$p >> $T/oe-apply.log 2>&1; then echo "FAIL $p" >> $T/oe-apply.log; oeok=0; fi
  fi
done < $T/oe-patches.txt
[ $oeok = 1 ] && build oe-0.9.9-19 $W/oe || { printf 'oe-0.9.9-19\tNO_APPLY\t-\n' >> $T/BUILD.tsv; st "oe NO_APPLY"; }

# reverts and pairs from revert-trial.tsv (commit class symptom arch status files)
while IFS=$'\t' read c cls sym arch status files; do
  case $status in
    REVERTS)
      tree_at $W/rev-$c v0.9.11
      if git -C $W/rev-$c revert --no-commit $c > /dev/null 2>&1; then build rev-$c $W/rev-$c
      else printf 'rev-%s\tNO_REVERT_ON_TB\t-\n' $c >> $T/BUILD.tsv; fi
      ;;
    NO_REVERT|AFTER_v0.9.11)
      tree_at $W/pair-$c-fix $c;    build pair-$c/fix $W/pair-$c-fix
      tree_at $W/pair-$c-parent $c^; build pair-$c/parent $W/pair-$c-parent ;;
  esac
done < ~/s50/bin/revert-trial.tsv
st "TOOLS DONE: $(grep -c $'\tOK' $T/BUILD.tsv) built"
touch $T/TOOLS-DONE
