#!/bin/bash
# Archive the invalid tail of the first S51 openEuler run (disk full from 16 Nov 2026 17:54 UTC on Testbed B).
# Keeps only rows of units whose result line is complete and was written before the disk filled.
set -eu
W=~/s51oe; V=$W/void-enospc-2026-11-16; cd $W
[ -d $V ] && { echo "already archived"; exit 1; }
mkdir -p $V/s48 $V/logs
cp results-oe.jsonl precond-oe.jsonl gcc-oe.jsonl stale-oe.jsonl STATUS FREEZE.sha256 $V/
mv OE-DONE run.out stale.lst $V/ 2>/dev/null || true
python3 - <<'PY'
import json
W = __import__("os").path.expanduser("~/s51oe")
def rows(f):
    out = []
    for l in open(f"{W}/{f}"):
        try: out.append(json.loads(l))
        except Exception: pass
    return out
good = [r for r in rows("results-oe.jsonl") if r.get("verdict")]
keep = {r["pkg"] for r in good}
open(f"{W}/void-enospc-2026-11-16/KEPT-UNITS.txt", "w").write("\n".join(sorted(keep)) + "\n")
for f in ("results-oe.jsonl", "precond-oe.jsonl", "gcc-oe.jsonl", "stale-oe.jsonl"):
    rs = [r for r in rows(f) if r.get("pkg") in keep]
    if f == "results-oe.jsonl": rs = good
    open(f"{W}/{f}", "w").write("".join(json.dumps(r) + "\n" for r in rs))
    print(f, len(rs))
PY
while read REL T; do
  grep -qx "$T" $V/KEPT-UNITS.txt && continue
  [ -e run.$T.log ] && mv run.$T.log $V/logs/
  [ -d s48/$T.x86_64 ] && mv s48/$T.x86_64 $V/s48/
done < units-x86.txt
echo "[$(date -u +%FT%TZ)] R void: tail after 17:54 UTC archived in void-enospc-2026-11-16 (disk full); kept $(wc -l < $V/KEPT-UNITS.txt) units" >> STATUS
ls $V/s48 | wc -l; ls $V/logs | wc -l
