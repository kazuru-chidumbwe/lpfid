#!/bin/bash
# openEuler 22.03 LTS SP4 hotpatch repository: what is published for kernel 5.10.0-216.0.0.115 and CVE-2025-21727.
# Read-only. Usage: advisory_check.sh OUTDIR   (writes listings, updateinfo matches and SUMMARY.txt)
set -u
OUT=$1; mkdir -p "$OUT"
BASE=https://repo.openeuler.org/openEuler-22.03-LTS-SP4/hotpatch_update
for arch in x86_64 aarch64; do
  curl -s -m 60 "$BASE/$arch/Packages/" -o "$OUT/packages-$arch.html"
  grep -oE 'href="[^"]*216\.0\.0\.115[^"]*\.rpm"' "$OUT/packages-$arch.html" | sed 's/href="//;s/"$//' | sort > "$OUT/k115-$arch.txt"
  curl -s -m 60 "$BASE/$arch/repodata/" -o "$OUT/repodata-$arch.html"
  ui=$(grep -oE 'href="[^"]*updateinfo[^"]*"' "$OUT/repodata-$arch.html" | head -1 | sed 's/href="//;s/"$//')
  : > "$OUT/updateinfo-$arch-matches.txt"
  if [ -n "$ui" ]; then
    curl -s -m 120 "$BASE/$arch/repodata/$ui" -o "$OUT/$ui"
    case "$ui" in
      *.gz) zcat "$OUT/$ui" ;;
      *.xz) xzcat "$OUT/$ui" ;;
      *.bz2) bzcat "$OUT/$ui" ;;
      *) cat "$OUT/$ui" ;;
    esac > "$OUT/updateinfo-$arch.xml" 2>/dev/null
    grep -n -E 'CVE-2025-21727|216\.0\.0\.115' "$OUT/updateinfo-$arch.xml" > "$OUT/updateinfo-$arch-matches.txt"
  fi
done
{
  date -u +"checked %Y-%m-%dT%H:%M:%SZ"
  for arch in x86_64 aarch64; do
    echo "== $arch: $(wc -l < "$OUT/k115-$arch.txt") hotpatch RPMs for 5.10.0-216.0.0.115"
    cat "$OUT/k115-$arch.txt"
    echo "-- updateinfo lines naming CVE-2025-21727 or 216.0.0.115: $(wc -l < "$OUT/updateinfo-$arch-matches.txt")"
    head -20 "$OUT/updateinfo-$arch-matches.txt" | cut -c1-200
  done
} > "$OUT/SUMMARY.txt"
cat "$OUT/SUMMARY.txt"
