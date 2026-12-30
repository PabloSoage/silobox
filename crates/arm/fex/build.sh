#!/bin/bash
# Makes FEX, what translates programs of Windows for Intel inside of a Wine for ARM64, from its source and with entry.patch.
# Usage: build.sh FOLDER. It needs git, cmake, ninja, python3, curl and xz.
set -euo pipefail
tag=FEX-2612.1 commit=89de358992ff7d14a789010f320d067866d9697d
case $(uname -m) in
    x86_64) mingw=x86_64 sum=7f4e94c4c3a22644d55d161c15c3c0cb4aae2373a83af87e460bb8c0af7058be ;;
    aarch64) mingw=aarch64 sum=8285046ceb5fb848bcdb8db2bdaef075725453b128ab339f8d4498140dd62eb5 ;;
esac
mingw=llvm-mingw-20261215-ucrt-ubuntu-22.04-$mingw
here=$(realpath "$(dirname "$0")"); mkdir -p "$1"; out=$(realpath "$1"); work=${WORK:-$(mktemp -d)}; mkdir -p "$work"; cd "$work"
if [ ! -d "$mingw" ]; then
    curl -sSfL --retry 5 -o mingw.tar.xz "https://github.com/mstorsjo/llvm-mingw/releases/download/20261215/$mingw.tar.xz"
    echo "$sum  mingw.tar.xz" | sha256sum -c --quiet && tar xf mingw.tar.xz && rm mingw.tar.xz
fi
export PATH="$work/$mingw/bin:$PATH"
if [ ! -d fex ]; then
    git -c advice.detachedHead=false clone -q --depth 1 -b $tag https://github.com/FEX-Emu/FEX fex
    [ "$(git -C fex rev-parse HEAD)" = $commit ]
    # Not those that only its tests use.
    git -C fex submodule update -q --init --depth 1 External/{vixl,fmt,xxhash,tracy,range-v3,unordered_dense,rpmalloc,drm-headers,Vulkan-Headers,zydis} Source/Common/cpp-optparse
fi
git -C fex checkout -q -- FEXCore Source
[ -n "${PLAIN:-}" ] || git -C fex apply "$here/entry.patch"
for kind in arm64ec:arm64ecfex aarch64:wow64fex; do
    triple=${kind%:*}-w64-mingw32 name=${kind#*:}
    cmake -S fex -B "$name" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_TOOLCHAIN_FILE="$work/fex/Data/CMake/toolchain_mingw.cmake" \
        -DMINGW_TRIPLE=$triple -DENABLE_LTO=False -DENABLE_ASSERTIONS=False -DENABLE_JEMALLOC_GLIBC_ALLOC=False -DBUILD_TESTING=False \
        -DTUNE_ARCH=generic -DTUNE_CPU=none -DRANGES_NATIVE=OFF > "$name.log" 2>&1 || { cat "$name.log"; exit 1; }
    cmake --build "$name" --target "$name" > "$name.log" 2>&1 || { grep -m5 -A8 "error" "$name.log"; exit 1; }
    $triple-strip --strip-unneeded "$name/Bin/lib$name.dll" -o "$out/lib$name.dll"
done
# Of FEX, and of what goes inside of them.
for part in . External/{cephes,fmt,range-v3,rpmalloc,tiny-json,tracy,unordered_dense,vixl,xxhash,zydis} Source/Common/cpp-optparse; do
    printf '\n==== %s\n\n' "${part/#./FEX}"; cat fex/"$part"/LICEN[CS]E*
done > "$out/LICENSE.txt"
{ printf '\n==== External/SoftFloat-3e\n\n'; sed '/\*\//q' fex/External/SoftFloat-3e/src/extF80_add.c; } >> "$out/LICENSE.txt"
ls -l "$out"
