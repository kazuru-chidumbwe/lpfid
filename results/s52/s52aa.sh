#!/bin/bash
# LPFid S52 (internal/S52-PREREG-2026-11-17.md, Atlas a28cea12): AArch64 load test of the openEuler 22.03-SP4 hotpatches
# ACC-1-1 to ACC-1-6 and openEuler's candidate fix modules plan1/plan2, one module per boot of the openEuler
# kernel 5.10.0-216.0.0.115.oe2203sp4.aarch64 under QEMU TCG. Testbed D lane 2. Out ~/lane2/s52aa/results,
# progress ~/lane2/s52aa/progress, flag ~/lane2/s52aa/S52AA-DONE.
set -u
B=~/lane2/s52aa; R=$B/results; P=$B/progress; mkdir -p $R $B/work; rm -f $B/S52AA-DONE
log(){ echo "[$(date -u +%FT%TZ)] $*" >> $P; }
cd $B/work
KRPM=kernel-5.10.0-216.0.0.115.oe2203sp4.aarch64.rpm
URL=https://repo.openeuler.org/openEuler-22.03-LTS-SP4/everything/aarch64/Packages/$KRPM
[ -s $KRPM ] || curl -s -x socks5h://127.0.0.1:1080 -o $KRPM $URL || { log "kernel download failed"; exit 1; }
log "kernel rpm $(sha256sum $KRPM)"
rm -rf kx && mkdir kx && (cd kx && rpm2cpio ../$KRPM | cpio -idm --quiet ./boot/vmlinuz-5.10.0-216.0.0.115.oe2203sp4.aarch64 2>/dev/null)
K=kx/boot/vmlinuz-5.10.0-216.0.0.115.oe2203sp4.aarch64
[ -s $K ] || { log "no vmlinuz in the rpm"; exit 1; }
log "vmlinuz $(sha256sum $K | cut -c1-16) $(file -b $K | cut -c1-80)"
if file -b $K | grep -qi gzip; then gunzip -c $K > Image; else cp $K Image; fi
# static BusyBox for arm64
docker pull -q --platform linux/arm64 busybox:1.36.1-musl > /dev/null && cid=$(docker create --platform linux/arm64 busybox:1.36.1-musl) \
  && docker cp $cid:/bin/busybox ./busybox && docker rm $cid > /dev/null || { log "busybox failed"; exit 1; }
log "busybox $(file -b busybox | cut -c1-60)"
# initramfs: /init loads the module named by mod= on the kernel command line
rm -rf ir && mkdir -p ir/bin ir/proc ir/sys ir/dev ir/mods && cp busybox ir/bin/busybox
for n in 1 2 3 4 5 6; do mkdir -p ir/mods/ACC-1-$n; cp $B/mods/kernel-5.10.0-216.0.0.115.oe2203sp4-ACC-1-$n.aarch64/*.ko ir/mods/ACC-1-$n/; done
for p in plan1 plan2; do mkdir -p ir/mods/$p; cp $B/candidates/cve21727-$p-klp-aarch64.ko ir/mods/$p/; done
cat > ir/init <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
mod=$(sed -n 's/.*mod=\([^ ]*\).*/\1/p' /proc/cmdline)
echo "S52 BEGIN $mod kernel=$(uname -r)"
f=$(ls /mods/$mod/*.ko | head -1); echo "S52 FILE $f $(sha256sum $f | cut -c1-16)"
t0=$(cat /proc/sys/kernel/tainted)
insmod $f; echo "S52 INSMOD rc=$?"
for p in /sys/kernel/livepatch/*; do
  [ -d "$p" ] || continue
  nm=${p##*/}
  echo "S52 STATE0 $nm enabled=$(cat $p/enabled) transition=$(cat $p/transition 2>/dev/null || echo none)"
  if [ "$(cat $p/enabled)" = 0 ]; then echo 1 > $p/enabled; echo "S52 ENABLE rc=$?"; fi
  i=0; while [ "$(cat $p/transition 2>/dev/null || echo 0)" != 0 ] && [ $i -lt 60 ]; do sleep 1; i=$((i+1)); done
  echo "S52 STATE1 $nm enabled=$(cat $p/enabled) transition=$(cat $p/transition 2>/dev/null || echo none) waited=$i"
  find $p -mindepth 2 -maxdepth 3 -type d | sed "s#^$p/#S52 FUNC #"
done
echo "S52 MODULES $(cut -d' ' -f1,3,5 /proc/modules | tr '\n' ';')"
echo "S52 TAINT $t0 -> $(cat /proc/sys/kernel/tainted)"
dmesg | grep -i -E "livepatch|klp|vmlinux_|cve21727|taint|magic|signature|module" | tail -40 | sed 's/^/S52 DMESG /'
echo "S52 END"
poweroff -f
INIT
chmod 755 ir/init
(cd ir && find . | cpio -o -H newc --quiet | gzip -9) > initrd.gz
log "initramfs $(sha256sum initrd.gz | cut -c1-16), init $(sha256sum ir/init | cut -c1-16)"
printf 'module\tinsmod_rc\tstate_before\tstate_after\tverdict\n' > $R/summary.tsv
for m in ACC-1-1 ACC-1-2 ACC-1-3 ACC-1-4 ACC-1-5 ACC-1-6 plan1 plan2; do
  log "$m boot"
  timeout 1500 qemu-system-aarch64 -M virt -cpu max -smp 4 -m 4096 -nographic -no-reboot \
    -kernel Image -initrd initrd.gz -append "console=ttyAMA0 rdinit=/init panic=-1 mod=$m" > $R/$m.console 2>&1
  rc=$?
  ins=$(grep -o 'S52 INSMOD rc=[0-9]*' $R/$m.console | head -1 | cut -d= -f2)
  s0=$(grep 'S52 STATE0' $R/$m.console | head -1 | cut -d' ' -f4-)
  s1=$(grep 'S52 STATE1' $R/$m.console | head -1 | cut -d' ' -f4-)
  if ! grep -q 'S52 END' $R/$m.console; then v="NO_RESULT(qemu rc=$rc)"
  elif [ "$ins" != 0 ]; then v=LOAD_FAIL
  elif echo "$s1" | grep -q 'enabled=1 transition=\(0\|none\)'; then v=LOADED_ENABLED
  else v=LOADED_DISABLED; fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$m" "$ins" "$s0" "$s1" "$v" >> $R/summary.tsv
  log "$m: $v ($s1)"
done
sha256sum $R/* > $R/SHA256SUMS
log "S52AA DONE"; touch $B/S52AA-DONE
