#!/bin/bash
# census packages whose exact-build vmlinux was gzipped (S44 data handling): decompress, check sha256 against
# ~/s44/vmlinux-sha256.txt, count position sites with possites.py, delete the copy. 3 packages at a time.
cat > ~/possites_gz_one.sh <<'X'
#!/bin/bash
pkg=$1; d=~/s44/x86/$pkg; PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python; T=/tmp/vml-$pkg
zcat $d/vmlinux.gz > $T
want=$(grep "$pkg" ~/s44/vmlinux-sha256.txt | awk '{print $1}' | head -1); got=$(sha256sum $T | awk '{print $1}')
if [ "$want" != "$got" ]; then echo "{\"corpus\": \"s44\", \"unit\": \"$pkg\", \"error\": \"sha256 mismatch\"}"; rm -f $T; exit 0; fi
$PY -c "
import json
for l in open('$HOME/s44/results-x86_64.jsonl'):
  r=json.loads(l)
  if r['pkg']=='$pkg':
    for m in r.get('modules',[]): print(m['ko'], m.get('patch') or '')" | while read ko patch; do
  [ -n "$patch" ] || continue
  (cd /tmp && LPFID_DISABLE=T1 $PY ~/possites.py ~/s44/blind-reloc-oracle-v2.1.py s44 $pkg $d/ko/$ko.ko $T $d $d/ref/$patch)
done
rm -f $T
X
ls ~/s44/x86/*/vmlinux.gz | xargs -n1 dirname | xargs -n1 basename | xargs -P 3 -n 1 bash ~/possites_gz_one.sh > ~/possites-gz.jsonl 2> ~/possites-gz.err
touch ~/possites-gz.DONE
