#!/bin/bash
# S50 Part G3 (internal/S50-PREREG-2026-11-15.md): Xen livepatch-build-tools (655ee93) on Xen 4.20.0.
# Stage 1 (this script, in container s50-xen): build the hypervisor with CONFIG_LIVEPATCH=y, list .part clones.
# Runs detached on Testbed B: setsid nohup bash ~/s50/g/g3_xen.sh > ~/s50/g/xen/run.out 2>&1 &
set -uo pipefail
X=~/s50/g/xen; mkdir -p $X; cd $X
st(){ echo "[$(date -u +%FT%TZ)] $*" >> $X/progress; }
cat > Dockerfile <<'EOF'
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential bison flex python3 \
    libelf-dev git wget xz-utils bc > /dev/null
EOF
docker build -q -t s50-xen . >> build-image.log 2>&1 || { st IMAGE_FAIL; exit 1; }
st image
[ -f xen-4.20.0.tar.gz ] || wget -q https://downloads.xenproject.org/release/xen/4.20.0/xen-4.20.0.tar.gz || { st FETCH_FAIL; exit 1; }
sha256sum xen-4.20.0.tar.gz > xen.sha256
[ -d livepatch-build-tools ] || cp -a ~/s50/../scratch-xenlp 2>/dev/null || \
  git clone -q https://xenbits.xen.org/git-http/livepatch-build-tools.git livepatch-build-tools
git -C livepatch-build-tools log -1 --format='%h %cs' >> progress
docker run --rm -v $X:/x s50-xen bash -c '
  set -e; cd /x; [ -d xen-4.20.0 ] || tar xzf xen-4.20.0.tar.gz
  cd xen-4.20.0/xen
  make -s defconfig > /x/defconfig.log 2>&1
  ./scripts/config -e LIVEPATCH -e FAST_SYMBOL_LOOKUP 2>/dev/null || sed -i "s/^# CONFIG_LIVEPATCH is not set/CONFIG_LIVEPATCH=y/" .config
  make -s olddefconfig >> /x/defconfig.log 2>&1 || true
  grep -E "^CONFIG_LIVEPATCH|^CONFIG_DEBUG=|CONFIG_CC_SPLIT_SECTIONS" .config > /x/config.txt
  make -j12 > /x/xen-build.log 2>&1
  cp xen-syms /x/xen-syms.orig
  nm xen-syms | grep -E "\.part\.[0-9]+$" > /x/parts.txt || true
  make -C /x/livepatch-build-tools > /x/lpbt-build.log 2>&1
' >> run.out 2>&1 && st "stage1 done: $(wc -l < parts.txt) .part clones" || st STAGE1_FAIL
touch STAGE1-DONE
