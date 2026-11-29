#!/bin/bash
# Expand one kernel-source tag as s54_one.sh does (tmpfs, inside s54-builder-sle) and list every source line that
# names the given functions, with the enclosing function (git grep -p style via grep -n and a scan back).
# usage: grep_tag.sh OTAG FUNC [FUNC ...]  -> /work/truelines/grep-<OTAG>.txt
OTAG=$1; shift
W=/work; G=$W/git/kernel-source.git; T=$W/tl-tmp/$OTAG; OUT=$W/truelines/grep-$OTAG.txt
rm -rf "$T"; mkdir -p "$T/ks"; git --git-dir="$G" archive "$OTAG" | tar -x -C "$T/ks"
mkdir -p "$T/scratch/linux-6.4.orig"; xz -d < $W/cache/linux-6.4.tar.xz | tar -x -C "$T/scratch/linux-6.4.orig" --strip-components=1
SEQ=./scripts/sequence-patch; [ -e "$T/ks/scripts/sequence-patch" ] || SEQ=./scripts/sequence-patch.sh
(cd "$T/ks" && SCRATCH_AREA="$T/scratch" $SEQ --fast --patch-dir="$T/tree" > "$T/seq.log" 2>&1) || { echo "SEQUENCE_FAIL" > $OUT; exit 0; }
cd "$T/tree"
: > $OUT
for f in "$@"; do
  echo "== $f" >> $OUT
  grep -rn --include=*.c --include=*.h -w "$f" . | while IFS=: read -r file line rest; do
    enc=$(awk -v L=$line 'NR<=L && /^[a-zA-Z_].*\(/ && !/;[[:space:]]*$/ {e=$0} NR==L{print e; exit}' "$file")
    echo "$file:$line: $(echo "$rest" | sed 's/^[[:space:]]*//' | cut -c1-90)   [in: $(echo "$enc" | cut -c1-80)]" >> $OUT
  done
done
echo GREP-DONE >> $OUT
