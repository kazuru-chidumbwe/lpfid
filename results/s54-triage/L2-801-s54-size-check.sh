#!/bin/bash
# LPFid S54 step 3.2 (RESCORE-PIPELINE-2026-11-27.md): reference objects against SUSE's shipped kernel-default, every
# release with reference objects. the build host ~/labq2. Output the build host's S54 directory-size/run/: size-check.jsonl,
# size-check-summary.json, err.txt (progress per release), packages.sha256; flag SIZE-DONE.
set -u
D=the build host's S54 directory-size; R=$D/run
rm -rf $R; mkdir -p $R
sha256sum $D/s54_size_check.py > $R/script.sha256
~/lane2/lpfid/venv/lpfid-oracle-v11/bin/python $D/s54_size_check.py the build host's S54 directory $R > $R/size-check.jsonl 2> $R/err.txt
rc=$?
(cd ~/s54/pkg && sha256sum kernel-default-6.4.0-*.x86_64.rpm) > $R/packages.sha256
echo "exit $rc" >> $R/err.txt
[ $rc = 0 ] && touch $R/SIZE-DONE
exit $rc
