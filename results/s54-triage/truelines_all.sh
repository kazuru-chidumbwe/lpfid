#!/bin/bash
# Host side: group the S54 candidate units (SCOPE_CANDIDATE, and PARTIAL_HEADER with full-rule SCOPE_CANDIDATE) by
# their O tag and run truelines_rel.sh per tag, 6 at a time. Output the build host's S54 directory/truelines/, flag TRUELINES-DONE.
S=$HOME/lane2/lpfid/s54; cd $S; mkdir -p truelines tl-tmp; rm -f TRUELINES-DONE
python3 - > truelines/jobs.txt <<'EOF'
import json, collections
by = collections.defaultdict(list)
for l in open("results.jsonl"):
    r = json.loads(l)
    if r.get("verdict") == "SCOPE_CANDIDATE" or (r.get("verdict") == "PARTIAL_HEADER" and r.get("verdict_full") == "SCOPE_CANDIDATE"):
        tag = [x.split()[1] for x in open(f"out/{r['pkg']}/meta.txt").read().splitlines() if x.startswith("otag ")][0]
        by[tag].append(r["pkg"])
for t, us in sorted(by.items()):
    print(t, *sorted(us))
EOF
echo "$(wc -l < truelines/jobs.txt) tags, $(awk '{n+=NF-1} END{print n}' truelines/jobs.txt) units"
# tl-tmp is a per-container tmpfs (RAM): the trees are disposable, and on the VM disk ten trees were I/O-bound
cat truelines/jobs.txt | xargs -P 10 -L 1 sh -c 'docker run --rm --cpuset-cpus 12-31 --memory 20g \
  --tmpfs /work/tl-tmp:rw,exec,size=10g --network none \
  -v '"$S"':/work -v /srv/lab/work/s54git:/work/git:ro s54-builder-sle bash /work/bin/truelines_rel.sh "$@"' _
touch TRUELINES-DONE
