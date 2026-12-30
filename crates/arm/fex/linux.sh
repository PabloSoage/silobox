#!/bin/bash
# Makes silobox-x86, what runs programs of Linux for Intel on ARM64: FEX, from its source and with alone.patch, in one file without
# libraries, as it has to run in containers of any system. Usage: linux.sh FOLDER, on ARM64. It needs git, cmake, ninja, clang and lld.
set -euo pipefail
tag=FEX-2612.1 commit=89de358992ff7d14a789010f320d067866d9697d
here=$(realpath "$(dirname "$0")"); mkdir -p "$1"; out=$(realpath "$1"); work=${WORK:-$(mktemp -d)}; mkdir -p "$work"; cd "$work"
if [ ! -d fex ]; then
    git -c advice.detachedHead=false clone -q --depth 1 -b $tag https://github.com/FEX-Emu/FEX fex
    [ "$(git -C fex rev-parse HEAD)" = $commit ]
    git -C fex submodule update -q --init --depth 1 External/{vixl,fmt,xxhash,tracy,range-v3,unordered_dense,rpmalloc,drm-headers,Vulkan-Headers,zydis,jemalloc_glibc} Source/Common/cpp-optparse
fi
git -C fex checkout -q -- FEXCore Source
git -C fex apply "$here/alone.patch"
cmake -S fex -B linux -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DUSE_LINKER=lld \
    -DCMAKE_EXE_LINKER_FLAGS=-static -DENABLE_LTO=True -DENABLE_ASSERTIONS=False -DBUILD_TESTING=False -DBUILD_FEXCONFIG=False \
    -DENABLE_JEMALLOC_GLIBC_ALLOC=False -DTUNE_ARCH=generic -DTUNE_CPU=none > linux.log 2>&1 || { cat linux.log; exit 1; }
cmake --build linux --target FEX > linux.log 2>&1 || { grep -m5 -A8 "error" linux.log; exit 1; }
strip linux/Bin/FEX -o "$out/silobox-x86"
ls -l "$out/silobox-x86"
