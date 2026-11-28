#!/bin/bash
# S49 C-1: arm64 openEuler images, same Dockerfiles as S40 x86-64 (osgcc for 4.19/5.10, release image for 24.03)
cd ~/s49/c1
for REL in openEuler-20.03-LTS-SP4 openEuler-22.03-LTS-SP1 openEuler-22.03-LTS-SP2 openEuler-22.03-LTS-SP3 openEuler-22.03-LTS-SP4 openEuler-24.03-LTS openEuler-24.03-LTS-SP1; do
  lc=$(echo $REL | tr A-Z a-z); base=$lc-arm64:latest
  if ! docker image inspect $base >/dev/null 2>&1; then
    curl -sfL -o img.tar.xz https://repo.openeuler.org/$REL/docker_img/aarch64/openEuler-docker.aarch64.tar.xz || { echo "$REL IMG_DL_FAIL"; continue; }
    id=$(docker load -i img.tar.xz | grep -o "Loaded image.*" | sed "s/Loaded image[^:]*: //"); docker tag "$id" $base; rm -f img.tar.xz
  fi
  df=~/s40/Dockerfile.$REL; [ $REL = openEuler-24.03-LTS ] && df=~/s40/Dockerfile.oe2403
  sed "1s#.*#FROM $base#" $df > Dockerfile.$REL.arm64
  docker build --platform linux/arm64 -q -t s49-$lc-arm64 -f Dockerfile.$REL.arm64 . > build.$REL.log 2>&1 || { echo "$REL BUILD_FAIL"; continue; }
  case $REL in *24.03*) ;; *)
    printf "FROM s49-$lc-arm64\nRUN dnf -y --allowerasing --disablerepo=\"update*\" distro-sync gcc cpp libgcc libgomp libstdc++ 2>&1 | tail -3; rpm -q gcc\n" > Dockerfile.$REL.osgcc.arm64
    docker build --platform linux/arm64 -q -t s49-$lc-osgcc-arm64 -f Dockerfile.$REL.osgcc.arm64 . >> build.$REL.log 2>&1 || { echo "$REL OSGCC_FAIL"; continue; };;
  esac
  echo "$REL OK $(docker run --rm --platform linux/arm64 s49-$lc$( case $REL in *24.03*) ;; *) echo -osgcc;; esac)-arm64 bash -c "uname -m; gcc --version | head -1" | tr "\n" " ")"
done
touch ~/s49/c1/IMAGES-DONE
