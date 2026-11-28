#!/bin/bash
# Rebuild the S40 openEuler builder images pruned in the Testbed B disk reclaim (16 Nov 2026), from the recorded
# Dockerfiles (~/s40/Dockerfile.<REL>) and the base image tarballs kept in ~/s40, the same two steps as
# s40_run.sh (release image) and s40_run_a3.sh (-osgcc: OS-repository compiler, 4.19/5.10 only). Then start the
# S51 openEuler resume run. Detached:
#   setsid nohup bash ~/s51oe/s51_oe_images.sh > ~/s51oe/images.out 2>&1 < /dev/null &
set -u
W=~/s51oe; cd ~/s40
st(){ echo "[$(date -u +%FT%TZ)] R $*" >> $W/STATUS; }
for REL in openEuler-22.03-LTS-SP2 openEuler-22.03-LTS-SP3 openEuler-22.03-LTS-SP4 openEuler-24.03-LTS openEuler-24.03-LTS-SP1; do
  img=s40-$(echo "$REL" | tr 'A-Z' 'a-z')
  if ! docker image inspect "$img" >/dev/null 2>&1; then
    base=$(docker load -i "img-$REL.tar.xz" | sed -n 's/^Loaded image: //p' | tail -1)
    ctx=$(mktemp -d); sed "1s|.*|FROM $base|" "Dockerfile.$REL" > "$ctx/Dockerfile"
    docker build -t "$img" "$ctx" > "$W/img.$REL.log" 2>&1 || { st "IMAGE FAIL $img"; touch $W/IMAGES-FAILED; exit 1; }
    rm -rf "$ctx"
  fi
  case $REL in *24.03*) use=$img;; *)
    use=$img-osgcc
    if ! docker image inspect "$use" >/dev/null 2>&1; then
      ctx=$(mktemp -d)
      printf 'FROM %s\nRUN dnf -y --allowerasing --disablerepo="update*" distro-sync gcc cpp libgcc libgomp libstdc++ 2>&1 | tail -3; rpm -q gcc\n' "$img" > "$ctx/Dockerfile"
      docker build -t "$use" "$ctx" > "$W/img.$REL.osgcc.log" 2>&1 || { st "IMAGE FAIL $use"; touch $W/IMAGES-FAILED; exit 1; }
      rm -rf "$ctx"
    fi;;
  esac
  st "image $use: $(docker run --rm "$use" gcc --version | head -1)"
done
st "images ready; starting resume"
cd $W && exec nice -n 19 ionice -c3 bash $W/s51_run_oe_resume.sh > $W/resume.out 2>&1 < /dev/null
