#!/usr/bin/env bash
# S51 openEuler: stage 2 of the stale-binding scan (as lab/s49/stale_c1.sh and lab/s51/s51_stale_stage2.sh):
# keep only targets the module does not itself patch. Same frozen code as the run (FREEZE.sha256:
# scope_diff_a2.py a2901104, stale_bind.py c7a5abb4).
# The 5 x86-64 modules whose stage-1 read failed on file permissions (root-owned extracts of NOT_SCORED units)
# are copied readable to ~/s51oe/permfix/ and given stage 1 there, with the same stale_bind.py.
set -uo pipefail
W=~/s51oe; PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python; A2=~/s48/a2; B49=~/s49/bin
cd $W
mkdir -p permfix; : > permfix/stale-permfix.jsonl
grep '"error"' stale-oe.jsonl | while read -r l; do
  pkg=$(echo "$l" | $PY -c 'import json,sys; print(json.loads(sys.stdin.read())["pkg"])')
  p=$(echo "$l" | $PY -c 'import json,sys; print(json.loads(sys.stdin.read())["path"])')
  d=$W/permfix/$pkg; mkdir -p $d; sudo cat "$p" > $d/$(basename "$p")
  ls $d/*.ko > $d/list
  (cd $B49 && $PY stale_bind.py $d/list | sed "s/^{/{\"pkg\": \"$pkg\", /" >> $W/permfix/stale-permfix.jsonl 2>> $W/permfix/stale.err)
done
cat stale-oe.jsonl permfix/stale-permfix.jsonl | grep -v '"error"' > stale-oe-all.jsonl
$PY - > stale-oe-unpatched.jsonl 2> stage2.err <<'PY'
import json, sys
sys.path.insert(0, "/home/test/s48/a2")
import scope_diff_a2 as sd
for l in open("stale-oe-all.jsonl"):
    r = json.loads(l)
    if not r.get("stale"):
        continue
    try:
        fm, cb, sh = sd.module_funcs(r["path"])
    except Exception as e:
        print(json.dumps({"path": r["path"], "pkg": r["pkg"], "error": repr(e)})); continue
    real = [s for s in r["stale"] if sd.norm(s["name"]) not in fm]
    print(json.dumps({"path": r["path"], "pkg": r["pkg"], "sha256": r["sha256"], "hits": len(r["stale"]), "unpatched_targets": real}))
PY
echo rc=$?
echo "modules scanned: $(wc -l < stale-oe-all.jsonl); with stage-1 hits: $(wc -l < stale-oe-unpatched.jsonl); with unpatched targets: $(grep -c '"unpatched_targets": \[{' stale-oe-unpatched.jsonl)"
tail -n 3 stage2.err permfix/stale.err
sha256sum $A2/scope_diff_a2.py $B49/stale_bind.py
