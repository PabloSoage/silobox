#!/bin/bash
# Puts beside silobox what `--isolation vm` needs: machine.sh FOLDER
# The first program of the machines is built, and their Linux is the one that `kernel.yml` published.
set -euo pipefail
tag=kernel-6.18.71-1
hash=242370b4126fe0b1393345dad35486a6b15a3878472291de56641a0e4327e655
to=$1; here=$(cd "$(dirname "$0")/../.." && pwd); target=x86_64-unknown-linux-musl
rustup target add $target
(cd "$here/crates/machine" && cargo build --release --locked --target $target)
cp "$here/crates/machine/target/$target/release/silobox-machine" "$to/"
curl -fsSL --retry 5 -o "$to/silobox-kernel" "https://github.com/PabloSoage/silobox/releases/download/$tag/silobox-kernel"
echo "$hash *$to/silobox-kernel" | sha256sum -c
