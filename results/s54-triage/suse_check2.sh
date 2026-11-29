#!/bin/sh
# Fetch two more shipped SUSE kernels and list the callers of the three global functions (read-only on SUSE data).
set -e
cd ~/s54
get() { # repo release-prefix
  python3 - "$1" "$2" <<'PY'
import json, sys
rows = json.load(open(f"pkgs-{sys.argv[1]}.json"))
for x in rows:
    n = x["loc"].split("/")[-1]
    if n.startswith("kernel-default-" + sys.argv[2] + ".") and n.endswith(".x86_64.rpm"):
        print(n); break
PY
}
for spec in "SLE-Module-Basesystem15-SP6-Updates 6.4.0-150600.23.81" "SLE-Module-Basesystem15-SP7-Updates 6.4.0-150700.53.78"; do
  set -- $spec
  F=$(get "$1" "$2"); echo "== $2 package $F"
  python3 s54_get_pkg.py "$1" "$F" | tail -1
  T=~/s54/x-$2; rm -rf "$T"; mkdir -p "$T"; cd "$T"
  rpm2cpio ~/s54/pkg/"$F" | cpio -idm --quiet "./boot/vmlinux-*" "./lib/modules/*/kernel/drivers/target/iscsi/iscsi_target_mod.ko.zst"
  gunzip -f boot/vmlinux-*.gz; zstd -dqf lib/modules/*/kernel/drivers/target/iscsi/iscsi_target_mod.ko.zst
  cp ~/s54/x-mptcp/calls.py .
  docker run --rm -v "$T":/w -w /w s53-builder-jammy:latest sh -c '
    V=$(ls boot/vmlinux-*-default); python3 calls.py $V --funcs __mptcp_subflow_push_pending,mptcp_subflow_shutdown --callers-of mptcp_schedule_work,aa_may_manage_policy
    objdump -dr --no-show-raw-insn lib/modules/*/kernel/drivers/target/iscsi/iscsi_target_mod.ko > iscsi.dis
    awk "/^[0-9a-f]+ <.*>:/{f=\$2} /iscsi_encode_text_output-0x4/{print f}" iscsi.dis | sort | uniq -c' | cut -c1-600
  cd ~/s54
done
