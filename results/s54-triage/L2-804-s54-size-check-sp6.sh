#!/bin/bash
# LPFid S54 step 3.2, second run (28 Nov 2026). The first run (run/) checked SP7 only: s54_get_pkg.py looked SP6
# repositories up in ~/s54/repos.json, which since the SP7 activation lists SP7 alone, so all 19 SP6 downloads
# failed. The SP6 repository list of 19 Nov (repos-15.6.json) still serves (HTTP 200 checked 28 Nov 06:20Z).
# Change: s54_get_pkg.py looks a repository up in repos.json, then repos-15.6.json, then repos-15.7.json (a lookup
# fallback only; copy of the old file kept as s54_get_pkg.py.v1). The size-check script is unchanged.
# Output the build host's S54 directory-size/run2/ as for run/; flag SIZE-DONE there. the build host ~/labq2.
set -u
D=the build host's S54 directory-size; R=$D/run2
cd ~/s54
[ -f s54_get_pkg.py.v1 ] || cp -p s54_get_pkg.py s54_get_pkg.py.v1
python3 - <<'EOF'
p = "s54_get_pkg.py"
s = open(p).read()
old = 'r = next(x for x in json.loads((D / "repos.json").read_text()) if x["name"] == repo)'
new = ('r = next(x for f in ("repos.json", "repos-15.6.json", "repos-15.7.json") if (D / f).exists()\n'
       '         for x in json.loads((D / f).read_text()) if x["name"] == repo)')
if old in s:
    open(p, "w").write(s.replace(old, new))
EOF
sha256sum s54_get_pkg.py.v1 s54_get_pkg.py > $D/get_pkg.sha256
rm -rf $R; mkdir -p $R
sha256sum $D/s54_size_check.py > $R/script.sha256
~/lane2/lpfid/venv/lpfid-oracle-v11/bin/python $D/s54_size_check.py the build host's S54 directory $R > $R/size-check.jsonl 2> $R/err.txt
rc=$?
(cd ~/s54/pkg && sha256sum kernel-default-6.4.0-*.x86_64.rpm) > $R/packages.sha256
echo "exit $rc" >> $R/err.txt
[ $rc = 0 ] && touch $R/SIZE-DONE
exit $rc
