#!/usr/bin/env bash
# S49 addendum m: injected-fault test of the stale-binding check (Testbed B).
# Population: the unmodified kpatch-build v0.9.11 and klp-build modules of the drawn real fixes (sites-*.jsonl from
# stalebind_sites.py). Per site (cap 10 per module, seeded per module): one mutant, then
#   1. stale_bind.py (unchanged) + the F_M filter of the 10 Nov scan           -> detected or not
#   2. the binding check (blind-reloc-oracle-v2.1.py) on parent and mutant      -> blind-spot measurement
#   3. load check on the pin kernel under KVM (protocol of lab/s12/load-check.sh)
# Detached: setsid nohup bash ~/s49/stalebind/stalebind_run.sh > ~/s49/stalebind/run.out 2>&1 &
set -uo pipefail
W=~/s49/stalebind; cd $W
PY=/opt/atlas/venvs/lpfid-oracle-v11/bin/python
ORACLE=~/s44/blind-reloc-oracle-v2.1.py
C=/opt/atlas/livepatch-corpus
echo $$ > pid; rm -f DONE; rm -rf mut logs work; mkdir -p mut logs work
st(){ echo "[$(date -u +%FT%TZ)] $*" >> $W/progress; }
st "start; stale_bind $(sha256sum ~/s49/bin/stale_bind.py | cut -c1-16) oracle $(sha256sum $ORACLE | cut -c1-16) mutate $(sha256sum stalebind_mutate.py | cut -c1-16)"

$PY - <<'PY' > plan.jsonl
import glob, hashlib, json, random
for f in sorted(glob.glob("sites-*.jsonl")):
    for l in open(f):
        r = json.loads(l)
        if "error" in r or not r["sites"]:
            continue
        s = list(r["sites"])
        rnd = random.Random(int(hashlib.sha256(("stalebind:" + r["sha256"]).encode()).hexdigest()[:8], 16))
        rnd.shuffle(s)
        for k, site in enumerate(sorted(s[:10], key=lambda x: (x["rela"], x["i"]))):
            parts = r["path"].split("/")
            print(json.dumps({"parent": r["path"], "parent_sha256": r["sha256"], "branch": parts[-4], "cve": parts[-3],
                              "k": k, "eligible_sites": len(r["sites"]), "site": site}))
PY
st "plan: $(wc -l < plan.jsonl) mutants from $(cut -d'"' -f4 plan.jsonl | sort -u | wc -l) modules"

declare -A TREE=( [6.1]=$C/linux-second-pin [6.6]=$C/pilot-work/linux [6.12]=$C/linux-6.12.51 [6.19]=$C/linux-6.19 )
: > results.jsonl
n=0
while IFS= read -r line; do
  n=$((n+1))
  parent=$(echo "$line" | $PY -c 'import json,sys;print(json.load(sys.stdin)["parent"])')
  b=$(echo "$line" | $PY -c 'import json,sys;print(json.load(sys.stdin)["branch"])')
  cve=$(echo "$line" | $PY -c 'import json,sys;print(json.load(sys.stdin)["cve"])')
  site=$(echo "$line" | $PY -c 'import json,sys;print(json.dumps(json.load(sys.stdin)["site"]))')
  k=$(echo "$line" | $PY -c 'import json,sys;print(json.load(sys.stdin)["k"])')
  id="$b-$cve-$k"; m=$W/mut/$id.ko; tree=${TREE[$b]}; d=$(dirname $(dirname $parent))
  $PY stalebind_mutate.py "$parent" "$site" "$m" > work/$id.mut 2> work/$id.mut.err || { st "$id MUTATE_FAIL"; continue; }
  # 1. stale-binding check
  echo "$m" > work/$id.lst
  $PY ~/s49/bin/stale_bind.py work/$id.lst > work/$id.stale 2>> work/$id.err
  # 2. binding check, parent and mutant
  refs="$(find $d/patched -name '*.o' 2>/dev/null | sort | tr '\n' ' ') $( [ -f $d/patch-hook.o ] && echo $d/patch-hook.o )"
  $PY $ORACLE "$parent" $refs --vmlinux $tree/vmlinux --modules-dir $tree > work/$id.oracle-parent 2>> work/$id.err
  $PY $ORACLE "$m" $refs --vmlinux $tree/vmlinux --modules-dir $tree > work/$id.oracle-mutant 2>> work/$id.err
  # 3. load check
  t=$W/work/$id.tree; rm -rf $t; mkdir -p $t/{bin,proc,sys,dev}
  cp /usr/bin/busybox $t/bin/busybox
  for a in sh mount cat ls dmesg poweroff insmod sleep grep echo find sed basename; do ln -sf busybox $t/bin/$a; done
  cp "$m" $t/m.ko
  cat > $t/init <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null
echo LC_BOOTED
insmod /m.ko
echo "LC_INSMOD_RC=$?"
n=0; en=; tr=
while [ $n -lt 60 ]; do
  for d in /sys/kernel/livepatch/*; do
    [ -d "$d" ] || continue
    en=$(cat $d/enabled 2>/dev/null); tr=$(cat $d/transition 2>/dev/null)
  done
  if [ "$en" = "1" ] && [ "$tr" = "0" ]; then break; fi
  sleep 1; n=$((n+1))
done
echo "LC_ENABLED=$en"
echo "LC_TRANSITION=$tr"
find /sys/kernel/livepatch -mindepth 3 -maxdepth 3 -type d | sed 's/^/LC_FUNC /'
dmesg | grep -i -E "livepatch|kpatch|klp|module|BUG|Oops" | sed 's/^/LC_DMESG /'
echo LC_DONE
poweroff -f
INIT
  chmod +x $t/init
  (cd $t && find . -print0 | cpio --null -o --format=newc 2>/dev/null | gzip -1) > work/$id.initrd.gz
  timeout 180 qemu-system-x86_64 -enable-kvm -m 1024 -smp 2 -nographic -no-reboot \
    -kernel $tree/arch/x86/boot/bzImage -initrd work/$id.initrd.gz \
    -append "console=ttyS0 panic=-1 nokaslr init=/init" < /dev/null > logs/$id.log 2>&1
  rm -rf $t work/$id.initrd.gz
  LINE="$line" $PY - "$id" "$m" >> results.jsonl <<'PY'
import hashlib, json, os, re, sys
sys.path.insert(0, "/home/test/s49/bin")
import scope_diff_s49 as sd
id_, m = sys.argv[1], sys.argv[2]
row = json.loads(os.environ["LINE"])
row["id"] = id_; row["mutant_sha256"] = hashlib.sha256(open(m, "rb").read()).hexdigest()
st = json.loads(open(f"work/{id_}.stale").read().splitlines()[0])
fm, _, _ = sd.module_funcs(m)
real = [s for s in st.get("stale", []) if sd.norm(s["name"]) not in fm]
row["stale_hits"] = len(st.get("stale", [])); row["stale_unpatched"] = len(real)
row["stale_detected"] = any(s["name"] == row["site"]["callee"] and s["offset"] == row["site"]["offset"] for s in real)
for who in ("parent", "mutant"):
    try:
        o = json.load(open(f"work/{id_}.oracle-{who}"))
        row[f"binding_{who}"] = o.get("overall_verdict"); row[f"binding_{who}_divergent"] = o.get("divergent_functions")
    except Exception as ex:
        row[f"binding_{who}"] = "ERROR " + repr(ex)[:80]
log = open(f"logs/{id_}.log", errors="replace").read()
g = lambda k: (re.findall(k + r"=(\S*)", log) or [""])[0].strip()
rc, en, tr = g("LC_INSMOD_RC"), g("LC_ENABLED"), g("LC_TRANSITION")
if "LC_BOOTED" not in log: o = "BOOT_FAIL"
elif rc != "0": o = "LOAD_FAIL"
elif en == "1" and tr == "0": o = "LOADED_ENABLED"
elif en == "1": o = "TIMEOUT"
elif "LC_DONE" in log: o = "NOT_ENABLED"
else: o = "TIMEOUT"
row["load_outcome"] = o
row["patched_functions"] = sorted(x.strip().split("/")[-1] for x in re.findall(r"LC_FUNC (\S+)", log))
row["oops"] = bool(re.search(r"Oops|BUG:", log))
print(json.dumps(row))
PY
  st "$n $id $(tail -1 results.jsonl | $PY -c 'import json,sys;r=json.loads(sys.stdin.read());print("stale",r["stale_detected"],"binding",r["binding_parent"],"->",r["binding_mutant"],"load",r["load_outcome"])')"
done < plan.jsonl
# parents through the stale check (false alarms on the same modules)
cut -d'"' -f4 plan.jsonl | sort -u > parents.lst
$PY ~/s49/bin/stale_bind.py parents.lst > parents.stale 2>> work/parents.err
sha256sum results.jsonl plan.jsonl parents.stale sites-*.jsonl > SHA256SUMS
st DONE; echo OK > DONE
