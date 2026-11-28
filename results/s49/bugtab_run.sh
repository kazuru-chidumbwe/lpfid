P=/opt/atlas/venvs/lpfid-oracle-v11/bin/python
grep SCOPE_CANDIDATE ~/s49/results-A.jsonl | grep klp-build | while read -r line; do
  cve=$(echo "$line" | $P -c 'import json,sys; print(json.load(sys.stdin)["cve"])')
  $P ~/s49/bugtab.py ~/s49/out/6.19/$cve "$line"
done
echo "== 31525 module and objects"
ko=$(ls /opt/atlas/s12/results/klp-gcc-13/6.19/CVE-2026-31525/build/*.ko)
readelf -sW $ko | grep -iE "jumptable|bpf_prog_run" | head
readelf -sW ~/s49/out/6.19/CVE-2026-31525/O/kernel/bpf/core.o | grep -iE "jumptable" | head -3
grep -iE "jumptable|___bpf_prog_run" /opt/atlas/s12/results/klp-gcc-13/6.19/CVE-2026-31525/klp-build.log | head
