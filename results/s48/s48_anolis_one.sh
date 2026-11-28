#!/bin/bash
# S48 OpenAnolis 7.7 scope recipe (internal/S48-PREREG-2026-10-30.md). Runs in the S34 container (s34a7) with
# /work = ~/s34-anolis; compiles in the /a7 chroot with gcc 4.8.5-44.0.1, the release the modules name, in the S34
# prepared tree of the package's kernel. usage: s48_anolis_one.sh <package name without .rpm>
# Output /work/s48/<pkg>/{ko,patches,all/{O,P,L},all/touched.txt,all/status,C1,build.log}
set -u
PKG="$1"; OUT="/work/s48/$PKG"; rm -rf "$OUT"; mkdir -p "$OUT/ko" "$OUT/patches" "$OUT/all"
exec > "$OUT/build.log" 2>&1
echo "== $PKG =="
mkdir -p /a7/work; mountpoint -q /a7/work || mount --bind /work /a7/work
U="/work/unpack/$PKG"
KO=$(find "$U" -name '*.ko' | head -1); PATCHF=$(find "$U" -name patch -type f | head -1)
[ -n "$KO" ] && [ -n "$PATCHF" ] || { echo "NO_MODULE_OR_PATCH"; exit 0; }
cp "$KO" "$OUT/ko/"; cp "$PATCHF" "$OUT/patches/001-hotfix.patch"
VER=$(echo "$PKG" | grep -oE '4\.19\.91-[0-9.]+' | sed 's/\.$//')
TREE=$(ls -d /work/kernels/$VER/tree/linux-* 2>/dev/null | head -1)
[ -d "$TREE" ] || { echo "NO_TREE $VER"; exit 0; }
echo "kernel $VER tree $TREE"
grep -E '^\+\+\+ b/' "$OUT/patches/001-hotfix.patch" | sed -E 's#^\+\+\+ b/##; s#\t.*##' | sort -u | while read f; do
  case "$f" in *.c) echo "${f%.c}.o";; include/*|arch/*/include/*) echo "HEADER_GLOBAL $f";;
    *.h) d=$(dirname "$f"); for c in $(grep -l "#include \"$(basename "$f")\"" "$TREE/$d"/*.c 2>/dev/null); do echo "$d/$(basename "${c%.c}").o"; done;;
    *) echo "OTHER $f";; esac; done | sort -u > "$OUT/all/touched.txt"
echo "touched: $(tr '\n' ' ' < "$OUT/all/touched.txt")"
first=1; PW="/work/s48tmp/$PKG-P"; pok=0
FILES=$(grep -E '^(\+\+\+ b/|--- a/)' "$OUT/patches/001-hotfix.patch" | sed -E 's#^(\+\+\+ b|--- a)/##; s#\t.*##' | sort -u)
for tag in O P L; do
  W="/work/s48tmp/$PKG-$tag"; rm -rf "$W"; mkdir -p /work/s48tmp; cp -al "$TREE" "$W"; ok=1; why=${tag}_PATCH_FAIL
  case $tag in
    P) (cd "$W" && patch -p1 --no-backup-if-mismatch < "$OUT/patches/001-hotfix.patch") >/dev/null || ok=0; pok=$ok;;
    # L from the O-to-P tree diff (mkl.sh), so the #line numbers are those of where the patch landed
    L) if [ $pok = 0 ]; then ok=0; why=L_NO_P
       else bash /work/s48bin/mkl.sh "$TREE" "$PW" /work/s48bin/fix-patch-lines /work/s48bin/recount.py $FILES > "$W.l.patch"
         (cd "$W" && patch -p1 --no-backup-if-mismatch < "$W.l.patch") >/dev/null || ok=0; rm -f "$W.l.patch"
         if [ $ok = 1 ]; then for f in $FILES; do python3 /work/s48bin/linecheck.py "$TREE/$f" "$PW/$f" "$W/$f" || { ok=0; why=L_LINES_BAD; }; done; fi
       fi; rm -rf "$PW";;
  esac
  if [ $ok = 0 ]; then echo "$why" | tee -a "$OUT/all/status"; [ $tag = P ] || rm -rf "$W"; continue; fi
  for o in $(grep -v ' ' "$OUT/all/touched.txt"); do
    rm -f "$W/$o"
    if chroot /a7 bash -lc "cd $W && make -j\$(nproc) KCFLAGS='-ffunction-sections -fdata-sections' $o" > /tmp/mk.$$ 2>&1 && [ -e "$W/$o" ]; then
      mkdir -p "$(dirname "$OUT/all/$tag/$o")"; cp "$W/$o" "$OUT/all/$tag/$o"
    else echo "  $tag not built: $o"; tail -3 /tmp/mk.$$; fi
  done
  if [ $tag = O ] && [ $first = 1 ]; then
    o1=$(cd "$OUT/all/O" 2>/dev/null && find . -name '*.o' | head -1 | sed 's#^\./##')
    [ -n "$o1" ] && { rm -f "$W/$o1"
      chroot /a7 bash -lc "cd $W && make KCFLAGS='-ffunction-sections -fdata-sections' $o1" >/dev/null 2>&1 \
        && mkdir -p "$(dirname "$OUT/C1/$o1")" && cp "$W/$o1" "$OUT/C1/$o1"; }; first=0
  fi
  [ $tag = P ] || rm -rf "$W"
done
rm -rf "$PW"
echo "DONE $PKG"
