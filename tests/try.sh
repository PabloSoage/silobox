s=target/release/silobox
$s pull alpine
for i in 1 2 3; do time $s run alpine uname -a; done
time $s run alpine sh -c 'for i in $(seq 500); do /bin/true || echo bad; done; echo done'
one() { perl -e 'alarm 40; exec @ARGV' "$@" 2>&1 | tail -c 3000; echo "= $?"; }
$s pull golang:1-alpine >/dev/null 2>&1; $s pull node:22-alpine >/dev/null 2>&1
one $s run golang:1-alpine go version
SILOBOX_TRACE=faults one $s run golang:1-alpine go env GOOS
one $s run node:22-alpine node -e "console.log(6*7)"
SILOBOX_TRACE=faults one $s run node:22-alpine node --version
LIMIT=20 MOST=20 tests/mac.sh $s
# 1798310090
