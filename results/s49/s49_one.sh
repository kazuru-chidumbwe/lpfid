#!/usr/bin/env bash
# S49 per-fix compile (internal/S49-PREREG-2026-11-07.md): O, (P,) L of every touched object of one real fix.
#   usage: s49_one.sh <branch> <cve> <stable sha> <out dir> <needP 0|1>
# Last line of <out>/build.log: DONE, or the failure (PATCH_FAIL, L_PATCH_FAIL, L_LINES_BAD, OBJ_FAIL <obj>).
set -u
BR=$1; CVE=$2; SHA=$3; OUT=$4; NEEDP=$5
S12=/opt/atlas/s12; BIN=$(cd "$(dirname "$0")" && pwd); B=/opt/atlas/s49/base/$BR
case $BR in 6.1|6.6) REPO=$S12/stable;; 6.12) REPO=$S12/stable612;; 6.19) REPO=$S12/stable619;; esac
KC="-ffunction-sections -fdata-sections"
export PATH=$S12/gccbin-gcc-13:$PATH
mkdir -p "$OUT"; LOG=$OUT/build.log; : > "$LOG"
say(){ echo "$*" >> "$LOG"; }
fin(){ say "$1"; rm -rf "$WK"; exit 0; }
WK=/opt/atlas/s49/work/$BR-$CVE; rm -rf "$WK"; mkdir -p "$WK"
[ -e "$B/.s49-base" ] || fin "NO_BASE"
[ -s "$OUT/fix.patch" ] || git -C "$REPO" show --format= --no-color "$SHA" > "$OUT/fix.patch"
FILES=$(grep -E '^(\+\+\+ b/|--- a/)' "$OUT/fix.patch" | sed -E 's#^(\+\+\+ b|--- a)/##; s#\t.*##' | sort -u)
OBJS=$(grep -E '^\+\+\+ b/.*\.c$' "$OUT/fix.patch" | sed -E 's#^\+\+\+ b/##; s#\.c$#.o#' | sort -u)
echo "$OBJS" > "$OUT/touched.txt"
[ -z "$OBJS" ] && fin "NO_C_FILE"

compile(){ # <tree> <tag>
  local W=$1 T=$2 o d b
  for o in $OBJS; do
    d=$(dirname "$o"); b=$(basename "$o")
    rm -f "$W/$o" "$W/$d/.$b.cmd" "$W/$d/.$b.d"
    if (cd "$W" && make KCFLAGS="$KC" "$o" > "$WK/mk-$T.log" 2>&1) && [ -f "$W/$o" ]; then
      mkdir -p "$(dirname "$OUT/$T/$o")"; cp "$W/$o" "$OUT/$T/$o"
      # anything built besides the target means the base was not up to date (recorded; the chain gate stops on it).
      # The tools build (objtool) records absolute paths, so it always rebuilds in a tree at another path; that is
      # TOOLS_REBUILD, done in the tree's own unlinked tools/ copy, and the same for O, P and L of a fix.
      x=$(grep -E '^  (CC|AS|LD|HOSTCC|GEN|UPD)' "$WK/mk-$T.log" | grep -v " $o\$")
      t=$(echo "$x" | grep -cE '[ /]tools/' || true)
      x=$(echo "$x" | grep -vE '[ /]tools/' | grep . | head -3 | tr '\n' ';')
      if [ "$t" -gt 0 ]; then say "TOOLS_REBUILD $T $o: $t lines"; fi
      if [ -n "$x" ]; then say "EXTRA_BUILD $T $o: $x"; fi
    else
      cp "$WK/mk-$T.log" "$OUT/mk-$T-fail.log"; return 1
    fi
  done
}

rm -rf "$OUT/O" "$OUT/P" "$OUT/L" "$OUT/C1"
# tools/ is written by the objtool rebuild: never share its inodes with the base. .git (6.1, 6.6 pins are git
# checkouts) is removed so setlocalversion cannot add -dirty to kernel.release once a patch is applied; the base
# was built clean at its tag, so the release string stays the base's own (6.1.119, 6.6.47).
untools(){ rm -rf "$1/tools" "$1/.git"; cp -a "$B/tools" "$1/tools"; }
cp -al "$B" "$WK/O"; untools "$WK/O"; compile "$WK/O" O || fin "OBJ_FAIL O"
if [ "$NEEDP" = 1 ]; then   # C1: the first O object compiled again
  o1=$(echo "$OBJS" | head -1); d=$(dirname "$o1"); b=$(basename "$o1")
  rm -f "$WK/O/$o1" "$WK/O/$d/.$b.cmd" "$WK/O/$d/.$b.d"
  (cd "$WK/O" && make KCFLAGS="$KC" "$o1" >/dev/null 2>&1) && mkdir -p "$(dirname "$OUT/C1/$o1")" && cp "$WK/O/$o1" "$OUT/C1/$o1"
fi
rm -rf "$WK/O"
cp -al "$B" "$WK/P"; untools "$WK/P"
(cd "$WK/P" && patch -p1 --fuzz=2 --no-backup-if-mismatch < "$OUT/fix.patch") > "$WK/patch.log" 2>&1 || { cp "$WK/patch.log" "$OUT/"; fin "PATCH_FAIL"; }
if [ "$NEEDP" = 1 ]; then compile "$WK/P" P || fin "OBJ_FAIL P"; fi
bash "$BIN/mkl.sh" "$B" "$WK/P" "$BIN/fix-patch-lines" "$BIN/recount.py" $FILES > "$OUT/l.patch"
cp -al "$B" "$WK/L"; untools "$WK/L"
(cd "$WK/L" && patch -p1 --no-backup-if-mismatch < "$OUT/l.patch") > "$WK/lpatch.log" 2>&1 || { cp "$WK/lpatch.log" "$OUT/"; fin "L_PATCH_FAIL"; }
for f in $FILES; do
  python3 "$BIN/linecheck_a3.py" "$B/$f" "$WK/P/$f" "$WK/L/$f" >> "$LOG" 2>&1 || fin "L_LINES_BAD $f"
done
rm -rf "$WK/P"
compile "$WK/L" L || fin "OBJ_FAIL L"
fin "DONE"
