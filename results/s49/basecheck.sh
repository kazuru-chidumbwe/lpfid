#!/bin/bash
# S49: every base file still has the content it had when the base was built (no write-back through cp -al links).
# .git/ is not checked: work trees drop .git before any build (s49_one.sh untools), so nothing in it reaches a
# compile, and git rewrites .git/index on a plain status or describe (addendum 9 Nov, item f).
r=0
for b in 6.1 6.6 6.12 6.19; do
  m=/opt/atlas/s49/base/$b.manifest
  [ -s "$m" ] || { echo "BASECHECK $b NO_MANIFEST"; r=1; continue; }
  n=$(grep -vc '  \./\.git/' "$m")
  bad=$(cd /opt/atlas/s49/base/$b && grep -v '  \./\.git/' "$m" | sha256sum -c --quiet - 2>&1 | head -5)
  if [ -n "$bad" ]; then echo "BASECHECK $b CHANGED $(echo "$bad" | tr '\n' ';')"; r=1; else echo "BASECHECK $b OK files=$n"; fi
done
exit $r
