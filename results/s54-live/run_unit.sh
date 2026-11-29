#!/bin/bash
# S54 running-kernel sample, host side (the build host). For one SUSE unit: unpack SUSE's shipped kernel-default package
# (vmlinuz, config, modules), take SUSE's shipped livepatch module of the unit, build the dependency closure of the
# modules the triggers need plus the livepatch's own dependencies, pack an initramfs (static busybox, init, the two
# static trigger programs) and boot it under KVM. Serial console to console.log, S54LIVE lines to result.txt.
# usage: run_unit.sh UNIT KVER      (KVER e.g. 6.4.0-150600.23.60)
set -u
U=$1; V=$2; S=$HOME/lane2/lpfid/s54; X=$HOME/lane2/lpfid/s54-live/$U; mkdir -p $X; cd $X
p() { echo "[$(date -u +%FT%TZ)] $*" >> progress; }
fail() { p "FAILED: $*"; touch FAILED; exit 1; }
rm -f DONE FAILED; p "start $U on $V"
PKG=$(ls ~/s54/pkg | grep "^kernel-default-$V\.[0-9]*\.x86_64\.rpm$" | head -1); [ -n "$PKG" ] || fail "no kernel package"
LP=$(ls $S/in/$U/ko/*.ko | head -1); [ -n "$LP" ] || fail "no livepatch module"
rm -rf root ir; mkdir -p root; (cd root && rpm2cpio ~/s54/pkg/$PKG | cpio -idm --quiet) || fail "unpack"
K=$(ls root/lib/modules | head -1); VMLINUZ=$(ls root/boot/vmlinuz-* | head -1); MD=root/lib/modules/$K
[ -s "$VMLINUZ" ] || fail "no vmlinuz"
mkdir -p ir/bin ir/proc ir/sys ir/dev ir/tmp ir/mods
find_mod() { find $MD -name "$1.ko*" | head -1; }
unz() { case $1 in *.zst) zstd -qdc $1;; *.xz) xz -dc $1;; *.gz) gzip -dc $1;; *) cat $1;; esac; }
order=""; seen=" "
add() { local m=$1 f d; m=${m//-/_}; case "$seen" in *" $m "*) return;; esac; seen="$seen$m "
  f=$(find_mod $m); [ -n "$f" ] || f=$(find_mod ${m//_/-}); [ -n "$f" ] || { p "module $m not found (built in?)"; return; }
  unz $f > ir/mods/$m.ko
  for d in $(/sbin/modinfo -F depends ir/mods/$m.ko 2>/dev/null | tr ',' ' '); do add $d; done
  order="$order $m.ko"; }
for m in af_alg algif_aead gcm ghash_generic ctr aesni_intel exfat; do add $m; done
for d in $(/sbin/modinfo -F depends $LP 2>/dev/null | tr ',' ' '); do add $d; done
echo $order | tr ' ' '\n' > ir/deps.txt; p "load order: $order"
cp /usr/bin/busybox ir/bin/busybox; cp $HOME/lane2/lpfid/s54-live/init ir/init; chmod +x ir/init; cp $LP ir/livepatch.ko
cp $HOME/lane2/lpfid/s54-live/bin/epoll_del $HOME/lane2/lpfid/s54-live/bin/aead ir/
cp $HOME/lane2/lpfid/s54-live/watch.txt $HOME/lane2/lpfid/s54-live/trace.txt ir/
sha256sum ~/s54/pkg/$PKG $VMLINUZ $LP ir/mods/*.ko ir/epoll_del ir/aead ir/init > inputs.sha256
grep -E "CONFIG_(CRYPTO_GCM|CRYPTO_USER_API_AEAD|FUNCTION_TRACER|LIVEPATCH|MODULE_SIG_FORCE)=" root/boot/config-* > config.txt
(cd ir && find . | cpio -o -H newc --quiet | gzip) > initramfs.gz
p "booting"
timeout 900 qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 4096 -nographic -no-reboot \
  -kernel $VMLINUZ -initrd initramfs.gz -append "console=ttyS0 panic=-1 nokaslr" > console.log 2>&1
p "qemu rc $?"
grep -a 'S54LIVE' console.log | tr -d '\r' > result.txt; p "result lines $(wc -l < result.txt)"
grep -q 'S54LIVE done' result.txt && { touch DONE; p DONE; } || fail "no done line (console.log)"
