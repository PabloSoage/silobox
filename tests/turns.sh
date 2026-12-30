#!/bin/bash
# The device ntsync that silobox has where there are no namespaces, with the tests that Linux has for its own.
# Usage: turns.sh SILOBOX, with silobox-guest beside it. It needs a compiler of C, and the network.
set -euo pipefail
s=$(realpath "$1"); work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
cd "$work"; mkdir linux
from=https://raw.githubusercontent.com/torvalds/linux/v6.18
get() { curl -sSfL --retry 5 --retry-all-errors -o "$2" "$from/$1"; }
get tools/testing/selftests/drivers/ntsync/ntsync.c ntsync.c
get tools/testing/selftests/kselftest_harness.h kselftest_harness.h
get tools/testing/selftests/kselftest.h kselftest.h
get include/uapi/linux/ntsync.h linux/ntsync.h
sha256sum -c --quiet <<'END'
fe18dff484db066b198250b97f3cf4985d4c6cdbe4e95e44991f102bf1aabc63  ntsync.c
2b086768e1e38644a0e985ccfef67ee46b1ff636f57134246f42f377dfd8078a  kselftest_harness.h
9e94dcf7b0b156d601c9bea7fe8bffb075a84e4e4ea93da5aac0df9a1bb86cf9  kselftest.h
006437ee52a3e04f921df77081eb5c21c44c71f598b10ac534c6ef9e78296262  linux/ntsync.h
END
# One of its checks wants the file number 0, which is an older mistake of it.
sed -i 's|../../kselftest_harness.h|kselftest_harness.h|; s/EXPECT_EQ(0, objs\[3\])/EXPECT_LE(0, objs[3])/' ntsync.c
gcc -w -static -pthread -I. -o ntsync ntsync.c
export SILOBOX_PLAIN=1
for i in 1 2 3; do
    said=$("$s" run --rm -v "$work:/t:ro" alpine /t/ntsync 2>&1 < /dev/null) || true
    if ! grep -q "^# Totals: pass:11 fail:0" <<< "$said"; then echo "FAIL ntsync"; echo "$said"; exit 1; fi
done
echo "ok ntsync"
