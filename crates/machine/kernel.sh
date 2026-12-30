#!/bin/bash
# Builds the Linux of the machines of `--isolation vm`: kernel.sh FOLDER
# It leaves there `silobox-kernel`, all of its configuration and the source that it is made from. It wants gcc, make, flex, bison, bc,
# the headers of libelf, perl and xz.
set -euo pipefail
version=6.18.71
hash=d11c81147c62c5e79497a5b21c53e157cc76ffca768b677f52d8433664896536
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"; out=$(cd "$1" && pwd)
work=$(mktemp -d); trap 'rm -r "$work"' EXIT
source=linux-$version.tar.xz
[ -f "$out/$source" ] || curl -fsSL -o "$out/$source" "https://cdn.kernel.org/pub/linux/kernel/v${version%%.*}.x/$source"
echo "$hash  $out/$source" | sha256sum -c --quiet
tar xJf "$out/$source" -C "$work"; cd "$work/linux-$version"
# The same wherever and whenever it is built with the same compiler.
export KBUILD_BUILD_TIMESTAMP='2026-12-23 00:00:00 UTC' KBUILD_BUILD_USER=silobox KBUILD_BUILD_HOST=silobox
make -s tinyconfig
./scripts/kconfig/merge_config.sh -m .config "$here/kernel.config" > /dev/null
make -s olddefconfig
missing=$(grep -o '^CONFIG_[A-Z0-9_]*=y' "$here/kernel.config" | grep -vxFf .config || true)
[ -z "$missing" ] || { echo "not taken: $missing" >&2; exit 1; }
make -s -j "$(nproc)" vmlinux
strip -o "$out/silobox-kernel" vmlinux
cp .config "$out/kernel-config.txt"
cat COPYING LICENSES/preferred/GPL-2.0 LICENSES/exceptions/Linux-syscall-note > "$out/COPYING.txt"
ls -l "$out"
