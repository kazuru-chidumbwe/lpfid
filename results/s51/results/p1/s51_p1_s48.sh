#!/usr/bin/env bash
# S51 Part P1 on the S48 corpora (internal/S51-PREREG-2026-11-16.md, Part P and the 16 Nov afternoon addendum):
# the frozen lab/s49/precond.py on the kept O and L objects of every shipped unit, no new compile.
#   Amazon Linux 2023: ~/s48/amzn/out/<release>/<unit>/   (one unit per shipped patch)
#   RHEL 10 (klp-build): ~/s47/work/s48/<pkg>/all          (one unit per package)
#   OpenAnolis 7.7:      ~/s34-anolis/s48/<pkg>/all         (one unit per package)
# RHEL 9 and the openEuler full history come from the S51 Part H runs (precond-rhel9.jsonl, precond-oe.jsonl).
# Detached: ~/s51p1/{progress,precond-<corpus>.jsonl,precond.err,FREEZE.sha256,DONE|FAILED}
set -uo pipefail
W=~/s51p1; mkdir -p $W; cd $W; echo $$ > pid
PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python; B49=~/s49/bin; export PYTHONHASHSEED=0
p() { echo "[$(date -u +%FT%TZ)] $*" >> $W/progress; }
sha256sum $B49/precond.py $B49/scope_diff_a2.py > FREEZE.sha256
run() { # <corpus> <unit dir> <label>
  local out
  out=$(cd $B49 && nice -n 19 ionice -c3 $PY precond.py "$2" 2>> $W/precond.err) || { echo "{\"corpus\": \"$1\", \"unit\": \"$3\", \"verdict\": \"ERROR\"}" >> $W/precond-$1.jsonl; return; }
  echo "$out" | sed "s#^{#{\"corpus\": \"$1\", \"unit\": \"$3\", #" >> $W/precond-$1.jsonl
}
p "start"
: > precond-amzn.jsonl; : > precond-rhel10.jsonl; : > precond-anolis.jsonl
for d in ~/s48/amzn/out/*/*/; do [ -d "$d/O" ] && [ -d "$d/L" ] && run amzn "$d" "$(basename $(dirname $d))/$(basename $d)"; done
p "amzn $(wc -l < precond-amzn.jsonl)"
for d in ~/s47/work/s48/*/all; do [ -d "$d/O" ] && [ -d "$d/L" ] && run rhel10 "$d" "$(basename $(dirname $d))"; done
p "rhel10 $(wc -l < precond-rhel10.jsonl)"
for d in ~/s34-anolis/s48/*/all; do [ -d "$d/O" ] && [ -d "$d/L" ] && run anolis "$d" "$(basename $(dirname $d))"; done
p "anolis $(wc -l < precond-anolis.jsonl)"
touch DONE; p DONE
