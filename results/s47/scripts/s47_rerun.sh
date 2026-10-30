#!/usr/bin/env bash
# S47 runner (Testbed B), internal/S47-PREREG-2026-10-30.md + A1 + A2. Every release in the frame, oldest first:
# reference build in rhel10-builder (s47_build_one.sh), then on the host: S44 scorer with census oracle v2.1 (frozen
# verdict), oracle v2.1 with LPFID_DISABLE=T1 (gate off, A2), the string-offset test, and the immediate check.
set -u
H=~/s47; WK=$H/work; PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python; ORC=~/s44/blind-reloc-oracle-v2.1.py
st(){ echo "[$(date -u +%FT%TZ)] $*" | tee -a $H/STATUS; }
st "start: oracle $(sha256sum $ORC | cut -c1-16), operators $(sha256sum ~/s44/lpfid-mutate-v2.1.py | cut -c1-16), recipe $(sha256sum $WK/s47_build_one.sh | cut -c1-16)"
while read -r name vr _; do
  rel="$name-$vr"; R="${rel#kpatch-patch-}"; R="${R%.el10_2}"; D=$WK/score/$R
  if ! grep -q '"ok": true' $D/meta.json 2>/dev/null; then
    docker exec -e SMDEV_CONTAINER_OFF=1 rhel10-builder bash /work/s47_build_one.sh "$rel"
    docker exec rhel10-builder chmod -R a+rwX /work/score >/dev/null 2>&1
  fi
  if ! ls $D/ko/*.ko >/dev/null 2>&1; then
    echo "{\"release\": \"$R\", \"status\": \"NO_MODULE\"}" >> $H/results-rhel10.jsonl; st "$R NO_MODULE"; continue
  fi
  if ! grep -q '"ok": true' $D/meta.json 2>/dev/null; then
    echo "{\"release\": \"$R\", \"status\": \"REFBUILD_FAIL\", \"reason\": \"$(tail -1 $D/build.log | tr -d '\"')\"}" >> $H/results-rhel10.jsonl
    st "$R REFBUILD_FAIL: $(tail -1 $D/build.log)"; continue
  fi
  KO=$(ls $D/ko/*.ko); REFS=$(find $D/ref -name '*.o' | sort)
  grep -q "\"pkg\": \"$R\"" $H/results-rhel10.jsonl 2>/dev/null || \
    $PY ~/s44/s44_score.py $ORC ~/s44/lpfid-mutate-v2.1.py $D $H/results-rhel10.jsonl >> $H/score.log 2>&1
  (cd /tmp && LPFID_DISABLE=T1 $PY $ORC $KO $REFS --vmlinux $D/vmlinux --modules-dir $D > $D/t1off.json 2> $D/t1off.err)
  $PY $H/s47_strstart.py $KO > $D/strstart.json 2> $D/strstart.err
  S27_ORACLE_DIR=/opt/atlas/lpfid S27_DISABLE=T1,IMM-FRAME $PY ~/s44/s27_immcheck.py $KO $REFS > $D/imm.json 2> $D/imm.err
  $PY - "$D" "$R" >> $H/summary-rhel10.jsonl <<'EOF'
import json, sys
D, R = sys.argv[1:]
t = json.load(open(f"{D}/t1off.json")); s = json.load(open(f"{D}/strstart.json"))
try:
    i = json.load(open(f"{D}/imm.json")); imm = i.get("multiset_verdict")
except Exception as e:
    imm = f"ERR {e}"[:80]
print(json.dumps({"release": R, "t1off": t["overall_verdict"], "sympos": t["sympos_verdict"],
                  "compared": t["functions_compared"], "div": [f["function"] for f in t["divergent_functions"]],
                  "str": s["counts"], "imm": imm}))
EOF
  st "$R scored: $(tail -1 $H/summary-rhel10.jsonl)"
done < $WK/rerun.txt
st "S47 rerun DONE"; touch $H/S47-RERUN-DONE
