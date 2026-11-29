#!/bin/sh
# Unpack SUSE's livepatch source (debugsource) for one unit and show one bsc directory (read-only on SUSE data).
# usage: suse_bsc_src.sh UNIT BSC
set -e
U=$1; B=$2
cd "$HOME/lane2/lpfid/s54"
DS=$(python3 - "$U" <<'EOF'
import json, os, sys
for f in ("~/s54/dbgsrc-units-15.6.jsonl", "~/s54/dbgsrc-units-15.7.jsonl"):
    for l in open(os.path.expanduser(f)):
        if l.strip():
            r = json.loads(l)
            if r["unit"] == sys.argv[1]:
                print(r["debugsource"])
EOF
)
echo "debugsource: $DS"
T=/tmp/suse-src-$U; rm -rf "$T"; mkdir -p "$T"; cd "$T"
rpm2cpio "$HOME/s54/src/$DS" | cpio -idm --quiet
D=$(find . -type d -name "bsc$B" | head -1); echo "dir: $D"; ls -la "$D"
for f in "$D"/*.c "$D"/*.h; do [ -f "$f" ] || continue; echo "=== $f ($(wc -l < "$f") lines)"; done
echo "--- klpp functions defined:"; grep -h -o "^[a-z].*klpp_[A-Za-z0-9_]*(" "$D"/*.c | sed 's/.*\(klpp_[A-Za-z0-9_]*\)(/\1/' | sort -u
echo "--- klp_funcs / livepatch registration:"; grep -rh -n "old_name\|KLP_\|klp_func" "$D" | head -20
