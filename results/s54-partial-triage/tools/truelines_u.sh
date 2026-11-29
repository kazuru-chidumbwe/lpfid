#!/bin/bash
[A line about a finding under coordinated disclosure is removed from the public copy.]
# with full-rule SCOPE_CANDIDATE), export from jammy.git at the unit's O tag (git archive, as s56u_one.sh builds O) the
# files its fix patches touch, and run truelines.py. Output ~/lane2/lpfid/s56u2/truelines/<unit>.json, flag TL-U-DONE.
S=$HOME/lane2/lpfid/s56u2; cd $S; mkdir -p truelines; rm -f TL-U-DONE
G=$HOME/lane2/lpfid/s53/git/jammy.git   # the clone s56u_one.sh mounts at /work/git/jammy.git
python3 -c "
import json
for l in open('results-u.jsonl'):
    r = json.loads(l)
    if r.get('verdict') == 'SCOPE_CANDIDATE' or (r.get('verdict') == 'PARTIAL_HEADER' and r.get('verdict_full') == 'SCOPE_CANDIDATE'):
        print(r['unit_id'])" > truelines/units.txt
echo "$(wc -l < truelines/units.txt) units"
while read U; do
  OTAG=$(sed -nE 's/^otag //p' out/$U/meta.txt)
  T=$(mktemp -d); FILES=$(cat out/$U/patches/*.patch | grep -E '^(\+\+\+ b/|--- a/)' | sed -E 's#^(\+\+\+ b|--- a)/##; s#\t.*##' | grep -v '^/dev/null$' | sort -u)
  EX=""; for f in $FILES; do git --git-dir=$G cat-file -e "$OTAG:$f" 2>/dev/null && EX="$EX $f"; done
  [ -n "$EX" ] && git --git-dir=$G archive "$OTAG" -- $EX | tar -x -C $T
  python3 $HOME/lane2/lpfid/s54/bin/truelines.py $T $S/out/$U $S/truelines/$U.json
  rm -rf $T
done < truelines/units.txt > truelines/run.log 2>&1
touch TL-U-DONE
