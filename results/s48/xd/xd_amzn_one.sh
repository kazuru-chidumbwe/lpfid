#!/bin/bash
# S48 cross-distribution check, Amazon: Amazon's own kpatch-build (0.9.10, amzn2023) run as livepatch.spec runs it
# (kpatch-build -R -r <kernel srpm> -v <debuginfo vmlinux>, kernel gcc matched; S43 recipe), on the synthetic
# .part-body patches from mkpatches.py, one patch per run, with --debug so create-diff-object's decisions are logged.
# Runs inside s26-builder with ~/s48/xd mounted at /work. usage: xd_amzn_one.sh <kernel nvr> <patch dir name>
set -u
KNVR="$1"; PD="/work/patches/$2"; W="/work/out/$KNVR"
rm -rf "$W"; mkdir -p "$W/dl"; exec > "$W/run.log" 2>&1
cd "$W/dl" || exit 2
dnf -q download --source "$KNVR" 2>&1 | tail -2
KSRPM="$(ls "$W"/dl/kernel*.src.rpm | head -1)"
KBASE="$(basename "$KSRPM" | sed -E 's/^(kernel[0-9.]*)-.*/\1/')"
KVER="$(basename "$KSRPM" | sed -E 's/^kernel[0-9.]*-(.*)\.src\.rpm$/\1/')"
echo "kernel srpm $KSRPM ($KBASE $KVER)"
dnf install -y --enablerepo='*debuginfo*' "${KBASE}-debuginfo-$KVER" > "$W/debuginfo.log" 2>&1
VMLINUX="/usr/lib/debug/lib/modules/${KVER}.x86_64/vmlinux"
[ -e "$VMLINUX" ] || { echo NO_VMLINUX; exit 0; }
dnf install -y dnf-plugins-core > "$W/builddep.log" 2>&1; dnf builddep -y "$KSRPM" >> "$W/builddep.log" 2>&1
GCCVER="$(readelf -p .comment "$VMLINUX" | grep -oE 'Red Hat [0-9]+\.[0-9]+\.[0-9]+-[0-9]+' | head -1 | awk '{print $3}')"
PKGVER="$(dnf -q list available --showduplicates gcc 2>/dev/null | awk -v v="$GCCVER" 'index($2,v)==1{print $2}' | tail -1)"
[ -n "$PKGVER" ] && { dnf install -y --allowerasing "gcc-$PKGVER" "cpp-$PKGVER" > "$W/gcc.log" 2>&1 || dnf downgrade -y "gcc-$PKGVER" "cpp-$PKGVER" >> "$W/gcc.log" 2>&1; }
CCHECK=""; gcc --version | head -1 | grep -q "Red Hat ${GCCVER}" || CCHECK="--skip-compiler-check"
echo "kernel gcc $GCCVER; $(gcc --version | head -1); ${CCHECK:-gcc matched}; $(rpm -q kpatch-build)"
python3 /work/fix_kpatch.py
export CACHEDIR="$W/kcache"
for p in "$PD"/*.patch; do
  name="$(basename "$p" .patch)"; mkdir -p "$W/$name"
  echo "== $name"
  kpatch-build -R -r "$KSRPM" -v "$VMLINUX" $CCHECK --debug --skip-cleanup -o "$W/$name" "$p" > "$W/$name/kpatch.log" 2>&1
  echo "  rc=$?"
  grep -E "changed function|new function|Patched objects|ERROR|no changed" "$W/$name/kpatch.log" | sed 's/^/  /'
  # create-diff-object's per-symbol decisions for the target and its clone
  f="${name#xd-}"; [ "$f" = check_object_size ] && f=__check_object_size; [ "$f" = module_address ] && f=__module_address
  grep -hE "($f|$f\.part\.[0-9]+)( |:|$)" "$CACHEDIR"/create-diff-object*.log "$W/$name/kpatch.log" 2>/dev/null | grep -iE "changed|same|new|profil|part" | sort -u | head -12 | sed 's/^/  cdo: /'
  cp -r "$CACHEDIR/tmp/output" "$W/$name/output" 2>/dev/null
  cp "$CACHEDIR/tmp/patched/"*.o "$W/$name/" 2>/dev/null
  find "$W/$name" -maxdepth 1 -name '*.ko' | sed 's/^/  ko: /'
done
rm -rf "$CACHEDIR/src" "$CACHEDIR/obj" "$W/dl"
echo "XD DONE"
