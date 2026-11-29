#!/bin/sh
# Patch s54_lines_partial.py for sharding and launch 24 shards (28 Nov 2026).
set -e
cd "$HOME/lane2/lpfid/s54"
python3 - <<'EOF'
u = open("s54_lines_partial.py").read()
if "NSHARD" not in u:
    a = "for pkg, r in sorted(res.items()):"
    assert u.count(a) == 1
    u = u.replace(a, "SH, NSH = int(os.environ.get(\"SHARD\", \"0\")), int(os.environ.get(\"NSHARD\", \"1\"))\n"
                     "for i_, (pkg, r) in enumerate(sorted(res.items())):\n    if i_ % NSH != SH:\n        continue")
    open("s54_lines_partial.py", "w").write(u)
print("patched")
EOF
cat > run_partial_lines.sh <<'EOF'
#!/bin/sh
# 28 Nov: line level of the partial rows in 24 shards (same script, rows split by index modulo 24).
cd "$HOME/lane2/lpfid/s54"; mkdir -p partial-lines
for k in $(seq 0 23); do
  SHARD=$k NSHARD=24 PYTHONPATH=/tmp/pyelf-lpfid nice -n 5 python3 s54_lines_partial.py > partial-lines/s$k.jsonl 2> partial-lines/s$k.err &
done
wait
cat partial-lines/s*.jsonl > s54-lines-partial.jsonl
sha256sum bin/s54_t1_reach_partial.py s54_lines_partial.py t1-reach-partial.jsonl s54-lines-partial.jsonl > partial-triage.sha256
touch PARTIAL-TRIAGE-DONE
EOF
chmod +x run_partial_lines.sh
rm -f PARTIAL-TRIAGE-DONE
setsid nohup ./run_partial_lines.sh > run_partial_lines.out 2>&1 < /dev/null &
echo launched
