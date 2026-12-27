#!/bin/bash
# Tries silobox-arm: run.sh SILOBOX_ARM. It needs gcc for ARM of 32 bits (gcc-arm-linux-gnueabihf).
# What comes out is compared with what a processor that runs those programs left (a Cortex-A53).
set -eo pipefail
arm=$(realpath "$1"); cd "$(dirname "$0")"
out=$(mktemp -d); trap 'rm -r "$out"' EXIT
build() { arm-linux-gnueabihf-gcc -march=armv7-a -mfpu=neon-vfpv4 -O2 -static -pthread "$@" -lm; }
for mode in arm thumb; do
    build -m$mode whole.c -o "$out/whole"
    "$arm" "$out/whole" | tail -1 | tee "$out/said"; grep -q "^0 wrong" "$out/said"
done
build -mthumb signals.c -o "$out/signals"
"$arm" "$out/signals" 5000
build -marm loops.c -o "$out/loops"
sum=$("$arm" "$out/loops" 20000 5 2> /dev/null | sha256sum)
[ "${sum%% *}" = f18770f7d1ef6cb30802c6a7862f4c0d7aac53f2d85b8092bc63298a3b136774 ]
echo "20000 loops are as they have to be"
