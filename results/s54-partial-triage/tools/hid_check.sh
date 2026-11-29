#!/bin/sh
# CVE-2024-50302 (HID, 18 SUSE units on 6.4.0-150600.23.22 and 23.25): does the shipped __hid_request call
# hid_alloc_report_buf out of line? Read-only on SUSE data; packages from ~/s54/pkg (sha256 checked at fetch).
set -e
cd ~/s54
for V in 6.4.0-150600.23.22 6.4.0-150600.23.25; do
  F=$(ls pkg | grep "^kernel-default-$V\.[0-9]*\.x86_64\.rpm$" | head -1)
  echo "== $V package $F sha256 $(sha256sum pkg/$F | cut -c1-16)"
  T=~/s54/x-hid-$V; rm -rf "$T"; mkdir -p "$T"; cd "$T"
  rpm2cpio ~/s54/pkg/"$F" | cpio -idm --quiet "./boot/vmlinux-*" "./boot/config-*" "./lib/modules/*/kernel/drivers/hid/hid.ko.zst" || true
  gunzip -f boot/vmlinux-*.gz 2>/dev/null || true
  echo "config: $(grep -E '^CONFIG_HID=' boot/config-* || echo none)"
  ls lib/modules/*/kernel/drivers/hid/hid.ko.zst 2>/dev/null && zstd -dqf lib/modules/*/kernel/drivers/hid/hid.ko.zst
  cp ~/s54/x-mptcp/calls.py .
  docker run --rm --network none -v "$T":/w -w /w s53-builder-jammy:latest sh -c '
    V=$(ls boot/vmlinux-*-default 2>/dev/null | head -1)
    K=$(ls lib/modules/*/kernel/drivers/hid/hid.ko 2>/dev/null | head -1)
    for I in $V $K; do
      echo "-- image $I"
      nm --defined-only $I | grep -E " (__hid_request|hid_alloc_report_buf)(\.[a-z0-9.]+)?$" || true
      python3 calls.py $I --funcs __hid_request --callers-of hid_alloc_report_buf
    done
    if [ -n "$K" ]; then
      objdump -dr --no-show-raw-insn $K > hid.dis
      echo "-- relocations to hid_alloc_report_buf in hid.ko, by function:"
      awk "/^[0-9a-f]+ <.*>:/{f=\$2} /R_X86_64_.*hid_alloc_report_buf/{print f}" hid.dis | sort | uniq -c
      echo "-- __hid_request body (calls and relocations):"
      awk "/^[0-9a-f]+ <__hid_request>:/{p=1;next} /^[0-9a-f]+ <.*>:/{p=0} p" hid.dis | grep -E "call|jmp|R_X86" | head -40
    fi' 2>&1 | cut -c1-400
  cd ~/s54
done
echo HID-CHECK-DONE
