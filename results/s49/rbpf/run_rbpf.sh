#!/bin/bash
# S49 R-bpf host side (Testbed B), detached: setsid nohup bash ~/s49/rbpf/run_rbpf.sh > ~/s49/rbpf/run.out 2>&1 &
set -u
R=~/s49/rbpf; T=/opt/atlas/livepatch-corpus/linux-6.19; cd $R
st(){ echo "[$(date -u +%FT%TZ)] $*" >> $R/progress; }
st start
rm -rf mod; mkdir mod; cp bpfdiv.c mod/; echo 'obj-m := bpfdiv.o' > mod/Makefile
PATH=/opt/atlas/s12/gccbin-gcc-13:$PATH make -C $T M=$R/mod modules > build-mod.log 2>&1 || { st "helper build FAILED"; exit 1; }
st "helper built $(sha256sum mod/bpfdiv.ko | cut -c1-16)"
[ -e ctl/build/lp2026_31525.ko ] || /opt/atlas/venvs/lpfid-oracle-v11/bin/python ctl_build.py > ctl.out 2>&1
st "control: $(tail -2 ctl.out | tr '\n' ' ')"
S11=$(ls /opt/atlas/s12/results/klp-gcc-13/6.19/CVE-2026-31525/build/*.ko)
for run in s11 control; do
  M=$S11; [ $run = control ] && M=$R/ctl/build/lp2026_31525.ko
  [ -f "$M" ] || { st "$run: no module"; continue; }
  rm -rf ir-$run; mkdir -p ir-$run/bin ir-$run/proc ir-$run/sys ir-$run/dev
  cp /bin/busybox ir-$run/bin/busybox; cp init ir-$run/init; chmod +x ir-$run/init
  cp mod/bpfdiv.ko ir-$run/; cp $M ir-$run/hotpatch.ko; echo "$run $(sha256sum $M | cut -c1-16)" > ir-$run/hotpatch.name
  (cd ir-$run && find . | cpio -o -H newc --quiet | gzip) > initramfs-$run.gz
  sha256sum $T/arch/x86/boot/bzImage $M mod/bpfdiv.ko initramfs-$run.gz >> inputs.sha256
  st "$run boot"
  timeout 600 qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 -nographic -no-reboot \
    -kernel $T/arch/x86/boot/bzImage -initrd initramfs-$run.gz -append "console=ttyS0 panic=-1 nokaslr" > console-$run.log 2>&1
  st "$run qemu rc $?"
  grep -a 'S49BPF' console-$run.log > result-$run.txt
  st "$run: $(grep -a 'sdiv32' result-$run.txt | sed 's/.*S49BPF //' | tr '\n' ' ')"
done
st DONE; touch $R/DONE
