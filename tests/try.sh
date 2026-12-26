s=target/release/silobox
for i in golang:1-alpine; do $s pull $i >/dev/null 2>&1; done
one() { echo "--- $*" | cut -c1-150; perl -e 'alarm 100; exec @ARGV' "$@" 2>&1 | tail -c ${SIZE:-3000}; echo "= ${PIPESTATUS[0]}"; }
SILOBOX_TRACE=faults SIZE=5000 one $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c "go build -o /ends /ends.go"
SILOBOX_TRACE=1 $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c "go build -o /ends /ends.go" > /tmp/o 2>&1
grep -n -B45 "Info {" /tmp/o | cut -c1-250 | head -120
# 1798313152
