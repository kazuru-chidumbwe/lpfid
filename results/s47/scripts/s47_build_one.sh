#!/bin/bash
# S47 RHEL 10 reference recipe (internal/S47-PREREG-2026-10-30.md + A1). Runs inside rhel10-builder.
# usage: s47_build_one.sh <release, e.g. kpatch-patch-6_12_0-211_49_1-2-3.el10_2>
# Independent reference, no generator in the path (Section 5.2.3, as S22 for klp-build): the exact kernel's source
# rpm prepared with rpmbuild -bp, RHEL's x86_64 config with the livepatch spec's CONFIG_LOCALVERSION, `make prepare`;
# the release's CVE patches applied with patch -p1 in spec order to a hard-linked copy of the prepared tree; only
# the touched objects compiled with KCFLAGS="-ffunction-sections -fdata-sections" and the RHEL gcc.
# Output /work/score/<R>/{ko/livepatch-<R>.ko, ref/<R>/<path>.o, vmlinux, klpobj/, build.log, meta.json}
# with R = release without "kpatch-patch-" and ".el10_2"; the module is renamed only so the S44 scorer's pairing
# (ko stem == "livepatch-" + ref dir) applies; its bytes are unchanged (sha256 in meta.json).
set -u
REL="$1"; R="${REL#kpatch-patch-}"; R="${R%.el10_2}"
F="/work/fetch/$REL"; O="/work/score/$R"; rm -rf "$O"; mkdir -p "$O/ko" "$O/ref/$R" "$O/klpobj"
exec > "$O/build.log" 2>&1
echo "== $REL =="
KO="$(find "$F/usr" -name '*.ko' | head -1)"
[ -n "$KO" ] || { echo "NO_MODULE"; echo '{"status":"NO_MODULE"}' > "$O/meta.json"; exit 0; }
cp "$KO" "$O/ko/livepatch-$R.ko"
KSRPM="$(cd "$F/src" && rpm2cpio "../$REL.src.rpm" | cpio -idm --quiet 'kernel-*.src.rpm' && ls kernel-*.src.rpm | head -1)"
KVER="$(echo "$KSRPM" | sed -E 's/^kernel-(.*)\.src\.rpm$/\1/')"          # 6.12.0-211.49.1.el10_2
echo "kernel srpm $KSRPM  kver $KVER"

# one prepared tree per kernel, reused across releases
T="/work/kt/$KVER"
if [ ! -e "$T/PREPARED" ]; then
  echo "== prepare kernel tree $KVER =="
  mkdir -p "$T"
  rpm --define "_topdir $T" -ivh "$F/src/$KSRPM" >/dev/null 2>&1
  dnf builddep -y --define "_topdir $T" "$T/SPECS/kernel.spec" > "$T/builddep.log" 2>&1 || tail -5 "$T/builddep.log"
  rpmbuild --define "_topdir $T" -bp "$T/SPECS/kernel.spec" > "$T/bp.log" 2>&1 || { tail -20 "$T/bp.log"; echo PREP_FAIL; exit 0; }
  TREE="$(ls -d "$T"/BUILD/kernel-"$KVER"/linux-*.x86_64 | head -1)"; cd "$TREE" || { echo "NO_TREE"; exit 0; }
  kv="${KVER%%-*}"; cp "configs/kernel-$kv-x86_64.config" .config
  ./scripts/config --set-str CONFIG_LOCALVERSION "-${KVER#*-}.x86_64"
  make -j"$(nproc)" prepare > "$T/prepare.log" 2>&1 || { tail -20 "$T/prepare.log"; echo PREPARE_FAIL; exit 0; }
  touch "$T/PREPARED"
fi

TREE="$(ls -d "$T"/BUILD/kernel-"$KVER"/linux-*.x86_64 | head -1)"

# exact-build vmlinux and target-module debug objects (position check)
DBG="/usr/lib/debug/lib/modules/$KVER.x86_64"
[ -e "$DBG/vmlinux" ] || dnf install -y "kernel-debuginfo-$KVER" > "$O/debuginfo.log" 2>&1
if [ -e "$DBG/vmlinux" ]; then cp "$DBG/vmlinux" "$O/vmlinux"; else echo "NO_VMLINUX"; fi
for obj in $(readelf -sW "$O/ko/livepatch-$R.ko" | grep -o -E '\.klp\.sym\.[A-Za-z0-9_-]+\.' | sed -E 's/^\.klp\.sym\.//; s/\.$//' | grep -vx vmlinux | sort -u); do
  f=$(find "$DBG" \( -name "$obj.ko*.debug" -o -name "$(echo "$obj" | tr _ -).ko*.debug" \) 2>/dev/null | head -1)
  [ -n "$f" ] && cp "$f" "$O/klpobj/$obj.ko" && echo "klp target $obj: $f" || echo "klp target $obj: no debug object"
done

# patched copy of the tree for this release
W="/work/rt/$R"; rm -rf "$W"; mkdir -p "$(dirname "$W")"; cp -al "$TREE" "$W"; cd "$W"
mapfile -t PATCHES < <(grep -E '^Source1[0-9][0-9]:' "$F/src/kpatch-patch.spec" | awk '{print $2}')
objs=(); ok=1
for p in "${PATCHES[@]}"; do
  echo "== patch $p"; patch -p1 --no-backup-if-mismatch < "$F/src/$p" || ok=0
  for f in $(grep -E '^\+\+\+ b/.*\.c$' "$F/src/$p" | sed -E 's#^\+\+\+ b/##'); do objs+=("${f%.c}.o"); done
done
mapfile -t objs < <(printf '%s\n' "${objs[@]}" | sort -u)
# A3: a .c that kbuild never compiles on its own (#included by another .c, e.g. rtmutex.c in rtmutex_api.c) is
# replaced by the objects in its directory that include it; those the config builds are kept, and the .c fails
# only if none of them builds
fixed=(); declare -A OPT
for o in "${objs[@]}"; do
  c="${o%.o}.c"; d="$(dirname "$c")"; b="$(basename "$c")"
  if grep -qE "(^|[[:space:]=+])${b%.c}\.o([[:space:]]|$)" "$d/Makefile" "$d/Kbuild" 2>/dev/null; then fixed+=("$o"); continue; fi
  inc=$(grep -l "#include \"$b\"" "$d"/*.c 2>/dev/null)
  if [ -n "$inc" ]; then for i in $inc; do fixed+=("${i%.c}.o"); OPT["${i%.c}.o"]="$c"; echo "included $c -> ${i%.c}.o"; done; else fixed+=("$o"); fi
done
mapfile -t objs < <(printf '%s\n' "${fixed[@]}" | sort -u)
declare -A INC_OK
for o in "${objs[@]}"; do
  if [ -n "${OPT[$o]:-}" ]; then
    rm -f "$o"
    if make -j"$(nproc)" KCFLAGS="-ffunction-sections -fdata-sections" "$o" > /tmp/mk.$$ 2>&1 && [ -e "$o" ]; then
      mkdir -p "$O/ref/$R/$(dirname "$o")"; cp "$o" "$O/ref/$R/$o"; echo "built $o (includes ${OPT[$o]})"; INC_OK["${OPT[$o]}"]=1
    else echo "not in config: $o"; fi
    continue
  fi
  rm -f "$o"
  if make -j"$(nproc)" KCFLAGS="-ffunction-sections -fdata-sections" "$o" > /tmp/mk.$$ 2>&1 && [ -e "$o" ]; then
    mkdir -p "$O/ref/$R/$(dirname "$o")"; cp "$o" "$O/ref/$R/$o"; echo "built $o"
  else echo "MAKE_FAIL $o"; tail -5 /tmp/mk.$$; ok=0; fi
done
for c in $(printf '%s\n' "${OPT[@]}" | sort -u); do
  [ -n "${INC_OK[$c]:-}" ] || { echo "MAKE_FAIL no object in this config includes $c"; ok=0; }
done
cd /work; rm -rf "$W"
python3 - "$O" "$R" "$KVER" "$ok" "${#PATCHES[@]}" "${#objs[@]}" <<'EOF'
import hashlib, json, subprocess, sys
O, R, kver, ok, np, no = sys.argv[1:]
ko = f"{O}/ko/livepatch-{R}.ko"
c = lambda f: subprocess.run(["readelf", "-p", ".comment", f], capture_output=True, text=True).stdout
gcc = subprocess.run(["gcc", "--version"], capture_output=True, text=True).stdout.splitlines()[0]
json.dump({"release": R, "kernel": kver, "ok": ok == "1", "patches": int(np), "objects": int(no),
           "ko_sha256": hashlib.sha256(open(ko, "rb").read()).hexdigest(), "gcc": gcc,
           "ko_comment": [l.strip() for l in c(ko).splitlines() if "GCC" in l][:2]},
          open(f"{O}/meta.json", "w"), indent=1)
EOF
echo "DONE $R ok=$ok objects=${#objs[@]}"
