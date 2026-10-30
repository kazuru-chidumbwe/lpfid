#!/bin/bash
# drive possites.py over the unmodified shipped x86-64 modules with an exact-build vmlinux, 6 jobs at a time;
# each job passes its reference directory, which possites.py expands to every .o under it
PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python
J=~/possites.jobs; : > $J
for C in s43 s44; do
  $PY -c "
import json
for l in open('$HOME/$C/results-x86_64.jsonl'):
  r=json.loads(l)
  for m in r.get('modules',[]): print(r['pkg'], m['ko'], m.get('patch') or '')" | while read pkg ko patch; do
    d=~/$C/x86/$pkg; [ -f $d/vmlinux ] && [ -n "$patch" ] || continue
    echo "$C $pkg $d/ko/$ko.ko $d/vmlinux $d $d/ref/$patch" >> $J
  done
done
for d in ~/s40/out-a3/*/; do
  [ -f $d/vmlinux ] || continue
  for k in $d/ko/*.ko; do echo "openEuler $(basename $d) $k $d/vmlinux $d/modules $d/ref" >> $J; done
done
for d in ~/s47/work/score/*/; do
  k=$(ls $d/ko/*.ko 2>/dev/null) || continue
  echo "rhel10 $(basename $d) $k $d/vmlinux $d $d/ref" >> $J
done
wc -l < $J > ~/possites.njobs
cat > ~/possites_one.sh <<'X'
#!/bin/bash
cd /tmp && LPFID_DISABLE=T1 /opt/atlas/venvs/lpfid-oracle-v11/bin/python ~/possites.py ~/s44/blind-reloc-oracle-v2.1.py $(sed -n "${1}p" ~/possites.jobs)
X
seq 1 $(cat ~/possites.njobs) | xargs -P 6 -n 1 bash ~/possites_one.sh > ~/possites.jsonl 2> ~/possites.err
touch ~/possites.DONE
