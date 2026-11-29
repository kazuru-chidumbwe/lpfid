#!/bin/sh
# One kernel for shipped_calls.sh: extract vmlinux and the three modules, run shipped_calls.py, clean up.
V=$1; W=${SHIPW:-$HOME/s54/shipped}
F=$(ls ~/s54/pkg | grep "^kernel-default-$V\.[0-9]*\.x86_64\.rpm$" | head -1)
if [ -z "$F" ]; then echo "{\"kernel\": \"$V\", \"v\": \"NO_PACKAGE\"}" > $W/$V.jsonl; exit 0; fi
T=$W/x-$V; rm -rf $T; mkdir -p $T; cd $T
rpm2cpio ~/s54/pkg/$F | cpio -idm --quiet "./boot/vmlinux-*" "./lib/modules/*/kernel/fs/exfat/exfat.ko.zst" \
  "./lib/modules/*/kernel/net/tls/tls.ko.zst" "./lib/modules/*/kernel/crypto/algif_aead.ko.zst" \
  "./lib/modules/*/kernel/drivers/target/iscsi/iscsi_target_mod.ko.zst" 2>/dev/null
gunzip -f boot/vmlinux-*.gz 2>/dev/null
for z in $(find lib -name "*.zst"); do zstd -dqf --rm $z; done
echo "$V $F $(sha256sum ~/s54/pkg/$F | cut -d' ' -f1)" > $W/$V.pkg
docker run --rm --network none -v $W:/w -w /w/x-$V s53-builder-jammy:latest sh -c \
  "python3 /w/shipped_calls.py $V /w/shipped_spec.json \$(ls boot/vmlinux-*-default) \$(find lib -name '*.ko')" > $W/$V.jsonl 2> $W/$V.err
cd $W; rm -rf $T
