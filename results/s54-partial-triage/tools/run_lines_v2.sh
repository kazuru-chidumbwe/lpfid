#!/bin/sh
# Corrected line step for the S54 78-candidate triage (MODE=cand) and the partial rows (MODE=partial), 24 shards each.
# Output the build host's S54 directory/lines-v2/s54-lines-v2-<mode>.jsonl, flag the build host's S54 directory/lines-v2/DONE.
S=$HOME/lane2/lpfid/s54; cd $S; D=$S/lines-v2; mkdir -p $D; rm -f $D/DONE $D/*.jsonl $D/*.err
for MODE in cand partial; do
  for SH in $(seq 0 23); do
    MODE=$MODE SHARD=$SH NSHARD=24 PYTHONPATH=$S/bin/pyelftools-0.33-py3-none-any.whl \
      python3 bin/s54_lines_v2.py > $D/$MODE-$SH.part 2> $D/$MODE-$SH.err &
  done
  wait
  cat $D/$MODE-*.part | sort > $D/s54-lines-v2-$MODE.jsonl; rm -f $D/$MODE-*.part
done
sha256sum $D/s54-lines-v2-*.jsonl > $D/SHA256SUMS; touch $D/DONE
