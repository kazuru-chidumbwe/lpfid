#!/bin/bash
# S48 dynamic check host side (Testbed B). Fetches the exact kernel (OS repository) and kernel-devel, builds the
# helper module in the S40 SP4 compiler image, packs an initramfs (static busybox, init, helper, shipped hotpatch
# module from the S40/S48 unit) and boots it under KVM; serial console to console.log.
set -eu
X=~/s48/dyn; cd $X
B=https://repo.openeuler.org/openEuler-22.03-LTS-SP4/OS/x86_64/Packages
K=5.10.0-216.0.0.115.oe2203sp4.x86_64
U=~/s48/oe/s48/kernel-5.10.0-216.0.0.115.oe2203sp4-ACC-1-6.x86_64
[ -s kernel.rpm ] || curl -sfL -o kernel.rpm $B/kernel-$K.rpm
[ -s kernel-devel.rpm ] || curl -sfL -o kernel-devel.rpm $B/kernel-devel-$K.rpm
sha256sum kernel.rpm kernel-devel.rpm $U/ko/*.ko > inputs.sha256
docker run --rm -v $X:/x s40-openeuler-22.03-lts-sp4-osgcc bash -c "
  set -e; cd /x; rm -rf kd kroot; mkdir kd kroot
  (cd kd && rpm2cpio ../kernel-devel.rpm | cpio -idm --quiet)
  (cd kroot && rpm2cpio ../kernel.rpm | cpio -idm --quiet)
  rm -rf mod; mkdir mod; cp padtest.c mod/; echo 'obj-m := padtest.o' > mod/Makefile
  make -C /x/kd/usr/src/kernels/$K M=/x/mod modules > build-mod.log 2>&1 || { tail -20 build-mod.log; exit 1; }
  gcc --version | head -1 >> build-mod.log"
VMLINUZ=$(find kroot -name 'vmlinuz*' -type f | head -1)
rm -rf ir; mkdir -p ir/bin ir/proc ir/sys ir/dev
cp /bin/busybox ir/bin/busybox; cp init ir/init; chmod +x ir/init
cp mod/padtest.ko ir/padtest.ko; cp $U/ko/*.ko ir/hotpatch.ko
(cd ir && find . | cpio -o -H newc --quiet | gzip) > initramfs.gz
echo "kernel $VMLINUZ"
timeout 600 qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 -nographic -no-reboot \
  -kernel $VMLINUZ -initrd initramfs.gz -append "console=ttyS0 panic=-1 nokaslr" > console.log 2>&1 || true
grep -a 'S48DYN' console.log | tail -n +1 > result.txt; wc -l result.txt
