#!/bin/bash
# One kernel-source tag: expand the O tree exactly as s54_one.sh does (kernel-source tag + its own sequence-patch --fast
# on the kernel.org linux-6.4 tarball), then run truelines.py for every candidate unit of that tag. Runs inside
# s54-builder-sle with the build host's S54 directory at /work and the kernel-source clone at /work/git (read-only).
# usage: truelines_rel.sh OTAG UNIT [UNIT ...]   -> /work/truelines/<unit>.json, log /work/truelines/<OTAG>.log
OTAG=$1; shift
W=/work; G=$W/git/kernel-source.git; D=$W/truelines; T=$W/tl-tmp/$OTAG
exec > "$D/$OTAG.log" 2>&1
rm -rf "$T"; mkdir -p "$T"
KS="$T/ks"; mkdir -p "$KS"; git --git-dir="$G" archive "$OTAG" | tar -x -C "$KS"
mkdir -p "$T/scratch/linux-6.4.orig"; xz -d < $W/cache/linux-6.4.tar.xz | tar -x -C "$T/scratch/linux-6.4.orig" --strip-components=1
SEQ=./scripts/sequence-patch; [ -e "$KS/scripts/sequence-patch" ] || SEQ=./scripts/sequence-patch.sh; echo "sequence tool: $SEQ"
(cd "$KS" && SCRATCH_AREA="$T/scratch" $SEQ --fast --patch-dir="$T/tree" > "$T/seq.log" 2>&1) \
  || { tail -5 "$T/seq.log"; echo "SEQUENCE_FAIL $OTAG"; rm -rf "$T"; exit 0; }
[ -f "$T/tree/Makefile" ] || { echo "SEQUENCE_FAIL no tree $OTAG"; rm -rf "$T"; exit 0; }
for U in "$@"; do python3 $W/bin/truelines.py "$T/tree" "$W/out/$U" "$D/$U.json"; done
rm -rf "$T"; echo "TAG-DONE $OTAG"
