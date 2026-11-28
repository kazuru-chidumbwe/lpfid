#!/bin/bash
# S48 RHEL 10 scope recipe (internal/S48-PREREG-2026-10-30.md). Runs inside rhel10-builder.
# usage: s48_rhel_one.sh <release, e.g. kpatch-patch-6_12_0-211_49_1-2-3.el10_2>
# Uses the S47 prepared tree of the release's kernel (/work/kt/<kver>, RHEL config, `make prepare`, gcc 14.3.1-4).
# The release is cumulative, so its one module is checked against all its CVE patches together: touched objects
# compiled with KCFLAGS="-ffunction-sections -fdata-sections" as O (unpatched), P (patches in spec order) and L
# (the O-to-P tree diff through scripts/livepatch/fix-patch-lines, mkl.sh; line numbers checked by linecheck.py).
# Output /work/s48/<R>/{ko,patches,all/{O,P,L},all/touched.txt,all/status,C1,build.log}
set -u
REL="$1"; R="${REL#kpatch-patch-}"; R="${R%.el10_2}"
F="/work/fetch/$REL"; OUT="/work/s48-a2/$R"; rm -rf "$OUT"; mkdir -p "$OUT/ko" "$OUT/patches" "$OUT/all"
exec > "$OUT/build.log" 2>&1
echo "== $REL =="
KO="$(find "$F/usr" -name '*.ko' | head -1)"
[ -n "$KO" ] || { echo "NO_MODULE"; echo "DONE $R no module"; exit 0; }
cp "$KO" "$OUT/ko/livepatch-$R.ko"
KVER="$(ls /work/kt | while read k; do [ -e "/work/kt/$k/PREPARED" ] && echo "$k"; done | grep -F "$(echo "$R" | sed -E 's/^([0-9]+)_([0-9]+)_([0-9]+)-([0-9]+)_([0-9]+)_([0-9]+)-.*/\1.\2.\3-\4.\5.\6/')" | head -1)"
T="/work/kt/$KVER"; TREE="$(ls -d "$T"/BUILD/kernel-"$KVER"/linux-*.x86_64 | head -1)"
[ -d "$TREE" ] || { echo "NO_TREE for $R"; exit 0; }
echo "tree $TREE"
FPL="$TREE/scripts/livepatch/fix-patch-lines"
mapfile -t PATCHES < <(grep -E '^Source1[0-9][0-9]:' "$F/src/kpatch-patch.spec" | awk '{print $2}')
i=0; for p in "${PATCHES[@]}"; do i=$((i+1)); cp "$F/src/$p" "$OUT/patches/$(printf %03d $i)-$p"; done
cd "$TREE"
touched(){ for f in $(cat "$OUT"/patches/*.patch | grep -E '^\+\+\+ b/' | sed -E 's#^\+\+\+ b/##; s#\t.*##' | sort -u); do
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
touched > "$OUT/all/touched.txt"; echo "touched: $(tr '\n' ' ' < "$OUT/all/touched.txt")"
KCF="-ffunction-sections -fdata-sections"
first=1; PW="/work/s48tmp-a2/$R-P"; pok=0
FILES=$(cat "$OUT"/patches/*.patch | grep -E '^(\+\+\+ b/|--- a/)' | sed -E 's#^(\+\+\+ b|--- a)/##; s#\t.*##' | sort -u)
for tag in O P L; do
  W="/work/s48tmp-a2/$R-$tag"; rm -rf "$W"; mkdir -p /work/s48tmp-a2; cp -al "$TREE" "$W"; ok=1; why=${tag}_PATCH_FAIL
  case $tag in
    P) for p in "$OUT"/patches/*.patch; do (cd "$W" && patch -p1 --no-backup-if-mismatch < "$p") > /dev/null || ok=0; done; pok=$ok;;
    # L from the O-to-P tree diff (mkl.sh), so the #line numbers are those of where the patches landed
    L) if [ $pok = 0 ]; then ok=0; why=L_NO_P
       else bash /work/s48bin/mkl.sh "$TREE" "$PW" "$FPL" /work/s48bin/recount.py $FILES > "$W.l.patch"
         (cd "$W" && patch -p1 --no-backup-if-mismatch < "$W.l.patch") > /dev/null || ok=0; rm -f "$W.l.patch"
         if [ $ok = 1 ]; then for f in $FILES; do python3 /work/s48bin-a2/linecheck_a2.py "$TREE/$f" "$PW/$f" "$W/$f" || { ok=0; why=L_LINES_BAD; }; done; fi
       fi; rm -rf "$PW";;
  esac
  if [ $ok = 0 ]; then echo "$why" | tee -a "$OUT/all/status"; [ $tag = P ] || rm -rf "$W"; continue; fi
  for o in $(grep -v ' ' "$OUT/all/touched.txt"); do
    rm -f "$W/$o"
    if (cd "$W" && make -j"$(nproc)" KCFLAGS="$KCF" "$o" > /tmp/mk.$$ 2>&1) && [ -e "$W/$o" ]; then
      mkdir -p "$(dirname "$OUT/all/$tag/$o")"; cp "$W/$o" "$OUT/all/$tag/$o"
    else echo "  $tag not in config: $o"; fi
  done
  if [ $tag = O ] && [ $first = 1 ]; then
    o1=$(ls "$OUT/all/O" >/dev/null 2>&1 && cd "$OUT/all/O" && find . -name '*.o' | head -1 | sed 's#^\./##')
    [ -n "$o1" ] && { rm -f "$W/$o1"
      (cd "$W" && make KCFLAGS="$KCF" "$o1" >/dev/null 2>&1) && mkdir -p "$(dirname "$OUT/C1/$o1")" && cp "$W/$o1" "$OUT/C1/$o1"; }; first=0
  fi
  [ $tag = P ] || rm -rf "$W"
done
rm -rf "$PW"
echo "DONE $R patches=${#PATCHES[@]}"
