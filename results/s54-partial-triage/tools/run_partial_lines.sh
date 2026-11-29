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
