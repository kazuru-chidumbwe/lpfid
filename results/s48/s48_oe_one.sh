#!/usr/bin/env bash
# S48 scope recipe for openEuler, from the S40 per-package recipe (same source, config, prepare and flags). S40 header:
# S40 per-package (runs in the matching openEuler container; native toolchain). For one SysCare hotpatch:
# fetch the shipped patch-kernel .ko, prep the kernel source (rpmbuild -bp on kernel.spec), apply the whole
# .syscare.tar.gz CVE patch set, and compile one reference object per changed file. Outputs /work/out/<tag>/.
#   args: <nvr-acc tag, e.g. kernel-6.6.0-28.0.0.34.oe2403-ACC-1-7> <arch> <repo-base-url>
set -u
TAG=$1; ARCH=$2; BASE=$3
OUT=/work/s48/$TAG.$ARCH; rm -rf "$OUT"; mkdir -p "$OUT/ko" "$OUT/patches" "$OUT/all"
log(){ echo "[$(date -u +%H:%M:%S)] S40 $TAG.$ARCH $*"; }
for t in curl rpm2cpio cpio patch lsdiff rpmbuild make gcc readelf; do
  command -v "$t" >/dev/null || { log "missing-tool $t"; exit 5; }
done
rm -rf ~/rpmbuild; WT=$(mktemp -d); cd "$WT"

# derive the shipped binary (patch-kernel-...) and source (kernel-...src.rpm) names
MOD="patch-${TAG}.$ARCH.rpm"
log "download shipped module $MOD"
curl -sL -o mod.rpm "$BASE/hotpatch_update/$ARCH/Packages/$MOD" || { log "mod-dl-fail"; exit 3; }
[ "$(stat -c%s mod.rpm)" -lt 1000 ] && { log "mod-404"; exit 3; }
rpm2cpio mod.rpm 2>/dev/null | cpio -idm 2>/dev/null
find . -name "*.ko" -exec cp {} "$OUT/ko/" \; 2>/dev/null
nko=$(ls "$OUT/ko"/*.ko 2>/dev/null | wc -l); log "shipped .ko: $nko"; [ "$nko" -eq 0 ] && { log "no-ko"; exit 3; }
echo "$MOD" > "$OUT/module_name.txt"; (readelf -p .comment "$OUT/ko"/*.ko 2>/dev/null | grep -i gcc | head -1) > "$OUT/toolchain.txt"

log "download source rpm"
curl -sL -o src.rpm "$BASE/hotpatch_update/source/Packages/${TAG}.src.rpm" || { log "src-dl-fail"; exit 3; }
[ "$(stat -c%s src.rpm)" -lt 100000 ] && { log "src-404"; exit 3; }
rpm2cpio src.rpm 2>/dev/null | cpio -idm 2>/dev/null
ls .syscare.tar.gz kernel.spec >/dev/null 2>&1 || { log "no-syscare-or-spec"; ls | head; exit 3; }

log "install src.rpm + rpmbuild -bp (prep kernel source)"
rpm -ivh --nodeps src.rpm >/tmp/inst.log 2>&1
SPEC=$(ls ~/rpmbuild/SPECS/kernel.spec 2>/dev/null | head -1); [ -z "$SPEC" ] && SPEC=$(ls ~/rpmbuild/SPECS/*.spec | head -1)
rpmbuild -bp --nodeps "$SPEC" >/tmp/bp.log 2>&1   # trailing %prep step may rc!=0
KDIR=$(find ~/rpmbuild/BUILD -maxdepth 4 -type d -name "kernel*" -o -maxdepth 4 -type d -name "linux-*" 2>/dev/null | while read d; do [ -f "$d/Makefile" ] && [ -d "$d/arch" ] && { echo "$d"; break; }; done)
[ -z "$KDIR" ] && { log "no-kdir"; tail -5 /tmp/bp.log; exit 4; }
log "kdir=$KDIR"; cd "$KDIR"
# config: the vendor's own build config from the exact binary kernel rpm, else the in-tree openeuler_defconfig.
# Never fall back to a generic defconfig (no ftrace/dynamic debug there, so every function would diverge).
KNVR=${TAG%%-ACC-*}; CFGSRC=""
for repo in OS everything update; do
  curl -sfL -o "$WT/kbin.rpm" "$BASE/$repo/$ARCH/Packages/$KNVR.$ARCH.rpm" && [ "$(stat -c%s "$WT/kbin.rpm")" -gt 1000000 ] && { CFGSRC="vendor-rpm:$repo"; break; }
  rm -f "$WT/kbin.rpm"
done
if [ -n "$CFGSRC" ]; then
  mkdir -p "$WT/kbin"; (cd "$WT/kbin" && rpm2cpio ../kbin.rpm | cpio -idm './boot/config-*' './lib/modules/*/config' 2>/dev/null)
  C=$(find "$WT/kbin" -type f -name "config*" | head -1); if [ -n "$C" ]; then cp "$C" .config; else CFGSRC=""; fi
fi
if [ -z "$CFGSRC" ]; then
  KA=$ARCH; [ "$ARCH" = x86_64 ] && KA=x86; [ "$ARCH" = aarch64 ] && KA=arm64
  [ -f "arch/$KA/configs/openeuler_defconfig" ] && cp "arch/$KA/configs/openeuler_defconfig" .config && CFGSRC="openeuler_defconfig"
fi
[ -z "$CFGSRC" ] && { log "no-config"; exit 4; }
make olddefconfig >/tmp/cfg.log 2>&1
echo "$CFGSRC $(sha256sum .config | cut -c1-16) $(grep -cE '^CONFIG_(FUNCTION_TRACER|DYNAMIC_DEBUG|LIVEPATCH)=y' .config)/3" > "$OUT/config.txt"
log "config=$(cat "$OUT/config.txt")"
make -j"$(nproc)" prepare modules_prepare >/tmp/prep.log 2>&1 || { log "prepare-fail"; tail -3 /tmp/prep.log; exit 4; }

# the shipped ACC build disables hot/cold partitioning when its module carries no .cold function; match it
XF=""; readelf -sW "$OUT"/ko/*.ko 2>/dev/null | grep -q '\.cold' || XF="-fno-reorder-blocks-and-partition"
echo "xflags=${XF:-none}" >> "$OUT/config.txt"
log "S48: O, P and L compiles of the files the cumulative patch set changes (xflags=${XF:-none})"
mkdir -p "$WT/syscare"; tar xzf "$WT/.syscare.tar.gz" -C "$WT/syscare" 2>/dev/null
i=0; for p in $(find "$WT/syscare" -name "*.patch" | sort | grep -v -E "${EXCLUDE:-^$}"); do i=$((i+1)); cp "$p" "$OUT/patches/$(printf %03d $i)-$(basename "$p")"; done
files=$(cat "$OUT"/patches/*.patch | grep -E '^\+\+\+ b/' | sed -E 's#^\+\+\+ b/##; s#\t.*##' | sort -u)
for f in $files; do case "$f" in *.c) echo "${f%.c}.o";; include/*|arch/*/include/*) echo "HEADER_GLOBAL $f";;
  *.h) d=$(dirname "$f"); for c in $(grep -l "#include \"$(basename "$f")\"" "$d"/*.c 2>/dev/null); do echo "${c%.c}.o"; done;; *) echo "OTHER $f";; esac; done | sort -u > "$OUT/all/touched.txt"
log "touched: $(tr '\n' ' ' < "$OUT/all/touched.txt")"
TREE=$(pwd); first=1; PW="$WT/w-P"; pok=0
FILES=$(cat "$OUT"/patches/*.patch | grep -E '^(\+\+\+ b/|--- a/)' | sed -E 's#^(\+\+\+ b|--- a)/##; s#\t.*##' | sort -u)
for tag in O P L; do
  W="$WT/w-$tag"; rm -rf "$W"; cp -al "$TREE" "$W"; ok=1; why=${tag}_PATCH_FAIL
  case $tag in
    P) for p in "$OUT"/patches/*.patch; do (cd "$W" && patch -p1 --fuzz=3 --no-backup-if-mismatch < "$p") >/dev/null 2>&1 || ok=0; done; pok=$ok;;
    # L from the O-to-P tree diff (mkl.sh), so the #line numbers are those of where the patches landed
    L) if [ $pok = 0 ]; then ok=0; why=L_NO_P
       else bash /work/mkl.sh "$TREE" "$PW" /work/fix-patch-lines /work/recount.py $FILES > "$WT/l.patch"
         (cd "$W" && patch -p1 --no-backup-if-mismatch < "$WT/l.patch") >/dev/null 2>&1 || ok=0
         if [ $ok = 1 ]; then for f in $FILES; do python3 /work/linecheck.py "$TREE/$f" "$PW/$f" "$W/$f" || { ok=0; why=L_LINES_BAD; }; done; fi
       fi; rm -rf "$PW";;
  esac
  if [ $ok = 0 ]; then echo "$why" >> "$OUT/all/status"; log "$why"; [ $tag = P ] || rm -rf "$W"; continue; fi
  for o in $(grep -v ' ' "$OUT/all/touched.txt"); do
    rm -f "$W/$o"
    if (cd "$W" && make KCFLAGS="-ffunction-sections -fdata-sections $XF" "$o" >/tmp/mk.log 2>&1) && [ -f "$W/$o" ]; then
      mkdir -p "$(dirname "$OUT/all/$tag/$o")"; cp "$W/$o" "$OUT/all/$tag/$o"
    else log "$tag not built: $o"; fi
  done
  if [ $tag = O ] && [ $first = 1 ]; then
    o1=$(cd "$OUT/all/O" 2>/dev/null && find . -name '*.o' | head -1 | sed 's#^\./##')
    [ -n "$o1" ] && { rm -f "$W/$o1"
      (cd "$W" && make KCFLAGS="-ffunction-sections -fdata-sections $XF" "$o1" >/dev/null 2>&1) && mkdir -p "$(dirname "$OUT/C1/$o1")" && cp "$W/$o1" "$OUT/C1/$o1"; }; first=0
  fi
  [ $tag = P ] || rm -rf "$W"
done
rm -rf "$PW"

# vmlinux from the exact kernel-debuginfo, so the scorer runs the sympos check on the positioned klp bindings
DBG="$BASE/debuginfo/$ARCH/Packages/${KNVR/kernel-/kernel-debuginfo-}.$ARCH.rpm"
if curl -sfL -o "$WT/dbg.rpm" "$DBG"; then
  mkdir -p "$WT/dbg"; (cd "$WT/dbg" && rpm2cpio ../dbg.rpm | cpio -idm '*/vmlinux' 2>/dev/null)
  V=$(find "$WT/dbg" -type f -name vmlinux | head -1); [ -n "$V" ] && cp "$V" "$OUT/vmlinux"
  # target kernel modules the hotpatch binds into (.klp.rela.<obj>.*): their debug objects, saved as <obj>.ko
  objs=$(readelf -SW "$OUT"/ko/*.ko 2>/dev/null | grep -o '\.klp\.rela\.[^. ]*' | sed 's/\.klp\.rela\.//' | grep -vx vmlinux | sort -u)
  mkdir -p "$OUT/modules"
  pats=$(for o in $objs; do echo "*/$(echo "$o" | sed 's/_/[-_]/g').ko*.debug"; done)   # drm.ko.debug or drm.ko-<ver>.debug
  [ -n "$pats" ] && (set -f; cd "$WT/dbg" && rpm2cpio ../dbg.rpm | cpio -idm $pats 2>/dev/null)
  for o in $objs; do
    D=$(find "$WT/dbg" -type f -name "*.debug" | grep -E "/$(echo "$o" | sed 's/_/[-_]/g')\.ko(-[^/]*)?\.debug$" | head -1)
    [ -n "$D" ] && cp "$D" "$OUT/modules/$o.ko"
  done
  log "target modules: $(echo $objs | wc -w) wanted, $(ls "$OUT/modules" | wc -l) found"
fi
log "vmlinux: $([ -f "$OUT/vmlinux" ] && echo yes || echo no)"
cd /; rm -rf "$WT" ~/rpmbuild
chmod -R a+rX "$OUT" 2>/dev/null   # so the host scorer (non-root) can read the root-written outputs
touch "$OUT/PKG-DONE"
log "PKG DONE ko=$nko"
