#!/bin/bash
# S49 Part C regression control: scope_diff_s49.py must equal scope_diff_a2.py byte for byte on S48 x86-64 outputs.
# Both tools run with PYTHONHASHSEED=0: the frozen A2 tool emits the data_added / data_printk_index keys in set
# order (do.keys() & dl.keys()), so its own output is not byte-stable across runs (8 Nov: 2 hashes in 4 runs, parsed
# JSON equal). Fixing the seed makes the byte test meaningful; a canonical (sorted) comparison is the cross-check.
# A third pass repeats the A2 tool under the fixed seed to show it is then stable.
export PYTHONHASHSEED=0
PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python; B=~/s49/bin; R=~/s49/regress-out; rm -rf $R; mkdir -p $R
n=0; same=0; canon=0; stable=0
for P in ~/s48/oe/s48/*.x86_64 ~/s47/work/s48/* ~/s47/work/s48-a2/*; do
  ko=$(ls $P/ko/*.ko 2>/dev/null | head -1); [ -z "$ko" ] && continue; [ -d $P/all/O ] || continue
  t=$(echo $P | tr / _)
  $PY $B/scope_diff_a2.py --module $ko --orig $P/all/O --lines $P/all/L --patched $P/all/P --patch $P/patches/*.patch > $R/a$t.json 2>&1
  $PY $B/scope_diff_s49.py --module $ko --orig $P/all/O --lines $P/all/L --patched $P/all/P --patch $P/patches/*.patch > $R/b$t.json 2>&1
  $PY $B/scope_diff_a2.py --module $ko --orig $P/all/O --lines $P/all/L --patched $P/all/P --patch $P/patches/*.patch > $R/r$t.json 2>&1
  n=$((n+1))
  if cmp -s $R/a$t.json $R/b$t.json; then same=$((same+1)); else echo "DIFFER $P"; fi
  cmp -s $R/a$t.json $R/r$t.json && stable=$((stable+1))
  $PY -c 'import json,sys
c=lambda f:json.dumps({k:(sorted(v,key=json.dumps) if isinstance(v,list) else v) for k,v in json.load(open(f)).items()},sort_keys=True)
sys.exit(c(sys.argv[1])!=c(sys.argv[2]))' $R/a$t.json $R/b$t.json && canon=$((canon+1))
done
(cd $R && sha256sum a*.json b*.json) > $R/SHA256
echo "REGRESSION byte $same of $n identical; canonical $canon of $n; A2 repeat stable $stable of $n (PYTHONHASHSEED=0)"
