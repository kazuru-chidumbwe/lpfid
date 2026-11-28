#!/usr/bin/env bash
# S49 base tree for one pin (internal/S49-PREREG-2026-11-07.md, Part A recipe). As S12 made its worker trees: a full
# copy of the pin tree (sources, config, build products), then every file of the release tarball restored by checksum
# and verified by a dry run. Then `make prepare` with the S49 KCFLAGS, so a per-fix compile rebuilds only its target.
#   usage: s49_base.sh <6.1|6.6|6.12|6.19>
set -eu
BR=$1; C=/opt/atlas/livepatch-corpus; S12=/opt/atlas/s12
case $BR in
  6.1)  PIN=6.1.119; TREE=$C/linux-second-pin;;
  6.6)  PIN=6.6.47;  TREE=$C/pilot-work/linux;;
  6.12) PIN=6.12.51; TREE=$C/linux-6.12.51;;
  6.19) PIN=6.19;    TREE=$C/linux-6.19;;
  *) echo "unknown branch $BR"; exit 2;;
esac
B=/opt/atlas/s49/base/$BR; PRI=$S12/pristine/linux-$PIN
[ -e "$B/.s49-base" ] && { echo "base $BR exists"; exit 0; }
rm -rf "$B"; mkdir -p "$B"
cp -a "$TREE/." "$B/"
rsync -rlpgoD --checksum "$PRI/" "$B/"
bad=$(rsync -rlc --dry-run --itemize-changes "$PRI/" "$B/" | grep -E '^(>f|cd|cL|>L)' | head -5 || true)
[ -n "$bad" ] && { echo "BASE_DIFFERS $bad"; exit 3; }
cmp -s "$TREE/.config" "$B/.config" || { echo "CONFIG_DIFFERS"; exit 3; }
export PATH=$S12/gccbin-gcc-13:$PATH
(cd "$B" && make -s KCFLAGS="-ffunction-sections -fdata-sections" prepare >"$B/.s49-prepare.log" 2>&1) || { echo "PREPARE_FAIL"; tail -5 "$B/.s49-prepare.log"; exit 4; }
echo "$BR $PIN $(sha256sum "$B/.config" | cut -c1-16) $(gcc --version | head -1)" > "$B/.s49-base"
# content manifest of the finished base, kept outside it; basecheck.sh proves no work tree wrote back through a link
(cd "$B" && find . -type f -print0 | sort -z | xargs -0 sha256sum) > "/opt/atlas/s49/base/$BR.manifest"
echo "BASE_OK $(cat "$B/.s49-base") files=$(wc -l < "/opt/atlas/s49/base/$BR.manifest")"
