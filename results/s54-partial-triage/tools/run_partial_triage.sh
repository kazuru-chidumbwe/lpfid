#!/bin/sh
# 28 Nov: triage of the PARTIAL_HEADER rows that are SCOPE_CANDIDATE under the full rule (T1 then line level).
S=$HOME/lane2/lpfid/s54
cd $S
docker run --rm --network none -v $S:/s54 s54-builder-sle python3 /s54/bin/s54_t1_reach_partial.py /s54 > $S/t1-reach-partial.jsonl 2> $S/t1-reach-partial.err
echo T1 $(wc -l < t1-reach-partial.jsonl) > partial-progress.txt
PYTHONPATH=/tmp/pyelf-lpfid python3 s54_lines_partial.py > s54-lines-partial.jsonl 2> s54-lines-partial.err
echo LINES $(wc -l < s54-lines-partial.jsonl) >> partial-progress.txt
sha256sum bin/s54_t1_reach_partial.py s54_lines_partial.py t1-reach-partial.jsonl s54-lines-partial.jsonl > partial-triage.sha256
touch PARTIAL-TRIAGE-DONE
