s=target/release/silobox
$s pull alpine
for i in golang:1-alpine postgres:17-alpine; do $s pull $i >/dev/null 2>&1; done
one() { echo "--- $*" | cut -c1-150; perl -e 'alarm 60; exec @ARGV' "$@" 2>&1 | tail -c ${SIZE:-3000}; echo "= ${PIPESTATUS[0]}"; }
SIZE=9000 SILOBOX_TRACE=1 one $s run golang:1-alpine go version
SILOBOX_TRACE=faults one $s run -e POSTGRES_PASSWORD=x postgres:17-alpine
one $s run -m 32m alpine tail /dev/zero
time $s run alpine sh -c 'i=0; while [ $i -lt 2000000 ]; do i=$((i+1)); done; times'
time $s run --cpus 0.5 alpine sh -c 'i=0; while [ $i -lt 2000000 ]; do i=$((i+1)); done; times'
LIMIT=30 MOST=30 tests/mac.sh $s
# 1798311245
