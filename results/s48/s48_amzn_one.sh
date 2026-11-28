#!/bin/bash
# S48 Amazon Linux 2023 scope recipe (internal/S48-PREREG-2026-10-30.md). Runs inside s26-builder, /work mounted.
# usage: s48_amzn_one.sh <kernel-livepatch package>
# The kernel source is prepared as kpatch-build -r does (rpmbuild -bp --nodeps, configs/kernel-<ver>-x86_64.config,
# EXTRAVERSION from the release), with the kernel's own gcc release, then `make olddefconfig prepare`. For each patch
# of the package the touched objects are compiled with the kernel's make and kpatch-build's KCFLAGS three times:
# O unpatched, P patched, L = the O-to-P tree diff through scripts/livepatch/fix-patch-lines (mkl.sh), line
# numbers checked by linecheck.py. No kpatch-build code runs.
# Output /work/out/<pkg>/<patch>/{O,P,L}/<path>.o, <patch>.patch, touched.txt; /work/out/<pkg>/{ko,build.log,C1}
set -u
PKG="$1"; OUT="/work/out/$PKG"; T="/work/tmp/$PKG"
rm -rf "$OUT" "$T"; mkdir -p "$OUT/ko" "$T/dl"
exec > "$OUT/build.log" 2>&1
echo "== $PKG =="
cd "$T/dl" || exit 2
dnf -q download "$PKG" 2>&1 | tail -2
dnf -q download --source "$PKG" 2>&1 | tail -2
for r in "$PKG"*.x86_64.rpm; do [ -e "$r" ] && rpm2cpio "$r" | cpio -idm 2>/dev/null; done
find . -name '*.ko*' -exec cp {} "$OUT/ko/" \;
for k in "$OUT/ko"/*.ko.*; do [ -e "$k" ] || continue; case "$k" in
  *.xz) xz -d -f "$k";; *.zst) zstd -d -f --rm "$k";; *.gz) gzip -d -f "$k";; esac; done
echo "shipped ko: $(ls "$OUT/ko"/*.ko 2>/dev/null | wc -l)"
R1="$T/r1"; mkdir -p "$R1"
rpm -D "_topdir $R1" -i "$PKG"*.src.rpm 2>/dev/null
mkdir -p "$T/patches"; for t in "$R1"/SOURCES/kernel-livepatch-*.tar; do [ -e "$t" ] && tar xf "$t" -C "$T/patches"; done
mapfile -t PATCHES < <(find "$T/patches" -name '*.patch' | sort)
KSRPM="$(ls "$R1"/SOURCES/kernel*-*.src.rpm 2>/dev/null | head -1)"
echo "kernel srpm: $KSRPM ; patches: ${#PATCHES[@]}"
[ -n "$KSRPM" ] && [ "${#PATCHES[@]}" -gt 0 ] || { echo "MISSING_SOURCES"; exit 0; }
KBASE="$(basename "$KSRPM" | sed -E 's/^(kernel[0-9.]*)-.*/\1/')"
KVR="$(basename "$KSRPM" | sed -E 's/^kernel[0-9.]*-(.*)\.src\.rpm$/\1/')"        # 6.12.22-27.96.amzn2023
KVER="${KVR%%-*}"; ARCHVERSION="$KVR.x86_64"

echo "== gcc of the kernel build =="
dnf install -y --enablerepo='*debuginfo*' "${KBASE}-debuginfo-$KVR" > "$T/debuginfo.log" 2>&1
VML="/usr/lib/debug/lib/modules/$ARCHVERSION/vmlinux"
GCCVER="$(readelf -p .comment "$VML" 2>/dev/null | grep -oE 'Red Hat [0-9]+\.[0-9]+\.[0-9]+-[0-9]+' | head -1 | awk '{print $3}')"
PKGVER="$(dnf -q list available --showduplicates gcc 2>/dev/null | awk -v v="$GCCVER" 'index($2,v)==1{print $2}' | tail -1)"
[ -n "$PKGVER" ] && { dnf install -y --allowerasing "gcc-$PKGVER" "cpp-$PKGVER" >/dev/null 2>&1 || dnf downgrade -y "gcc-$PKGVER" "cpp-$PKGVER" >/dev/null 2>&1; }
gcc --version | head -1
gcc --version | grep -q "Red Hat $GCCVER" || { echo "GCC_MISMATCH want $GCCVER"; exit 0; }
rm -f /usr/lib/debug/lib/modules/$ARCHVERSION/vmlinux

echo "== prepare kernel tree (as kpatch-build -r) =="
R2="$T/r2"; mkdir -p "$R2"
rpm -D "_topdir $R2" -ivh "$KSRPM" >/dev/null 2>&1
dnf builddep -y "$KSRPM" > "$T/builddep.log" 2>&1
SPEC="$(ls "$R2"/SPECS/kernel*.spec | head -1)"
rpmbuild -D "_topdir $R2" -bp --nodeps --target=x86_64 "$SPEC" > "$T/bp.log" 2>&1 || { tail -5 "$T/bp.log"; echo PREP_FAIL; exit 0; }
TREE="$(ls -d "$R2"/BUILD/kernel-*/linux-* | head -1)"; cd "$TREE" || { echo NO_TREE; exit 0; }
sed -i "s/^EXTRAVERSION.*/EXTRAVERSION = -${ARCHVERSION##*-}/" Makefile
CFG="configs/kernel-$KVER-x86_64.config"; [ -e "$CFG" ] || { echo "NO_CONFIG $CFG"; exit 0; }
make mrproper >/dev/null 2>&1; cp "$CFG" .config
make olddefconfig >/dev/null 2>&1 && make -j"$(nproc)" prepare > "$T/prepare.log" 2>&1 || { tail -10 "$T/prepare.log"; echo PREPARE_FAIL; exit 0; }
FPL=/work/fix-patch-lines
KCF="-I/usr/share/kpatch/patch -ffunction-sections -fdata-sections"

# touched objects of a patch (S47 A3 included-.c rule; local headers by quoted include, transitively)
touched(){ local p=$1 o c d b inc h
  for f in $(grep -E '^\+\+\+ b/' "$p" | sed -E 's#^\+\+\+ b/##; s#\t.*##'); do
    case "$f" in
      *.c) d=$(dirname "$f"); b=$(basename "$f")
           if grep -qE "(^|[[:space:]=+])${b%.c}\.o([[:space:]]|$)" "$d/Makefile" "$d/Kbuild" 2>/dev/null; then echo "${f%.c}.o"
           else inc=$(grep -l "#include \"$b\"" "$d"/*.c 2>/dev/null); for i in $inc; do echo "${i%.c}.o"; done; [ -z "$inc" ] && echo "${f%.c}.o"; fi;;
      include/*|arch/*/include/*) echo "HEADER_GLOBAL $f";;
      *.h) d=$(dirname "$f"); h=$(basename "$f")
           for i in $(grep -l "#include \"$h\"" "$d"/*.c 2>/dev/null); do echo "${i%.c}.o"; done;;
      *) echo "OTHER $f";;
    esac
  done | sort -u; }

build(){ local dir=$1 tag=$2 list=$3 o ok=1
  for o in $(grep -v ' ' "$list"); do
    rm -f "$dir/$o"
    if (cd "$dir" && make -j"$(nproc)" KCFLAGS="$KCF" "$o" > "$T/mk.$$" 2>&1) && [ -e "$dir/$o" ]; then
      mkdir -p "$(dirname "$4/$tag/$o")"; cp "$dir/$o" "$4/$tag/$o"
    else echo "  $tag not built: $o"; tail -3 "$T/mk.$$"; fi
  done; }

first=1
for p in "${PATCHES[@]}"; do
  name="$(basename "$p" .patch)"; D="$OUT/$name"; mkdir -p "$D"; cp "$p" "$D/$name.patch"
  touched "$p" > "$D/touched.txt"; echo "== $name: $(tr '\n' ' ' < "$D/touched.txt")"
  for tag in O P L; do
    W="$T/w-$tag"; rm -rf "$W"; cp -al "$TREE" "$W"
    ok=1; why=${tag}_PATCH_FAIL
    case $tag in
      P) (cd "$W" && patch -p1 --no-backup-if-mismatch < "$p") > /dev/null || ok=0;;
      # L is made from the O-to-P tree diff (mkl.sh), so the #line numbers fix-patch-lines adds are those of where
      # the patch landed; linecheck.py then proves every untouched line keeps its unpatched number
      L) if [ -e "$T/P_FAILED" ]; then ok=0; why=L_NO_P
         else
           files=$(grep -E '^(\+\+\+ b/|--- a/)' "$p" | sed -E 's#^(\+\+\+ b|--- a)/##; s#\t.*##' | sort -u)
           bash /work/mkl.sh "$TREE" "$T/w-P" "$FPL" /work/recount.py $files > "$D/$name.lines.patch"
           (cd "$W" && patch -p1 --no-backup-if-mismatch < "$D/$name.lines.patch") > /dev/null || ok=0
           if [ $ok = 1 ]; then for f in $files; do
             python3 /work/linecheck.py "$TREE/$f" "$T/w-P/$f" "$W/$f" || { ok=0; why=L_LINES_BAD; }; done; fi
         fi;;
    esac
    [ $tag = P ] && { rm -f "$T/P_FAILED"; [ $ok = 0 ] && touch "$T/P_FAILED"; }
    if [ $ok = 1 ]; then build "$W" "$tag" "$D/touched.txt" "$D"; else echo "  $why"; echo "$why" >> "$D/status"; fi
    if [ $tag = O ] && [ $first = 1 ]; then          # C1: compile the first unpatched object that built a second time
      o1=$(cd "$D/O" 2>/dev/null && find . -name '*.o' | head -1 | sed 's#^\./##')
      if [ -n "$o1" ]; then rm -f "$W/$o1"
        (cd "$W" && make KCFLAGS="$KCF" "$o1" >/dev/null 2>&1) && mkdir -p "$(dirname "$OUT/C1/$o1")" && cp "$W/$o1" "$OUT/C1/$o1"
        first=0; fi
    fi
    [ $tag = P ] || rm -rf "$W"
  done
  rm -rf "$T/w-P" "$T/P_FAILED"
done
cd /work; rm -rf "$T"
echo "DONE $PKG patches=${#PATCHES[@]}"
