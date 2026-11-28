#!/usr/bin/env bash
# S49: stale-binding scan over the Part C-1 outputs, run after C1-DONE (as the 10 Nov scan, same two stages:
# stale_bind.py, then scope_diff_s49.module_funcs to keep only targets the module does not patch).
# Detached: ~/s49/stale-c1/{progress,stale-bind.jsonl,stale-bind-unpatched.jsonl,DONE|FAILED}
set -uo pipefail
PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python; export PYTHONHASHSEED=0
O=~/s49/stale-c1; mkdir -p $O; echo $$ > $O/pid
p() { echo "[$(date -u +%FT%TZ)] $*" >> $O/progress; }
p "waiting for ~/s49/c1/C1-DONE"
until [ -f ~/s49/c1/C1-DONE ]; do sleep 60; done
p "C1-DONE seen; listing modules"
find ~/s49/c1/work -name '*.ko' | sort > $O/kos.txt
p "$(wc -l < $O/kos.txt) modules"
nice -n 19 $PY ~/s49/bin/stale_bind.py $O/kos.txt > $O/stale-bind.jsonl 2> $O/stale-bind.err || { p "stale_bind FAILED"; touch $O/FAILED; exit 1; }
nice -n 19 $PY - "$O" > $O/stale-bind-unpatched.jsonl 2> $O/stage2.err <<'EOF' || { p "stage 2 FAILED"; touch $O/FAILED; exit 1; }
import json, sys
sys.path.insert(0, "/home/test/s49/bin")
import scope_diff_s49 as sd
O = sys.argv[1]
for l in open(f"{O}/stale-bind.jsonl"):
    r = json.loads(l)
    if not r.get("stale"):
        continue
    try:
        fm, cb, sh = sd.module_funcs(r["path"])
    except Exception as e:
        print(json.dumps({"path": r["path"], "error": repr(e)})); continue
    real = [s for s in r["stale"] if sd.norm(s["name"]) not in fm]
    print(json.dumps({"path": r["path"], "sha256": r["sha256"], "hits": len(r["stale"]), "unpatched_targets": real}))
EOF
p "scanned $(wc -l < $O/stale-bind.jsonl); with stale refs $(wc -l < $O/stale-bind-unpatched.jsonl); with unpatched targets $(grep -c '"unpatched_targets": \[{' $O/stale-bind-unpatched.jsonl)"
touch $O/DONE; p DONE
