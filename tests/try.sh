s=target/release/silobox
for i in golang:1-alpine; do $s pull $i >/dev/null 2>&1; done
$s pull node:22-alpine >/dev/null 2>&1
SILOBOX_TRACE=faults $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c 'go build -o /ends /ends.go; echo NOW; /ends 0; /ends 0; /ends 100; go version; go version; go tool compile -V;echo NOW; go build -a -o /ends /ends.go' 2>&1 | grep -A60 NOW | grep "TMP\|NOW" | cut -c1-200 | head -40
for i in 1 2; do
SILOBOX_TRACE=faults $s run node:22-alpine sh -c 'node -e 0; node -e 0' 2>&1 | grep "TMP"
done
for i in 1 2; do
$s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c 'time go build -o /ends /ends.go; time go build -a -o /ends /ends.go; time /ends 0; time /ends; time go version' 2>&1 | grep real
done
ls -l ~/Library/*/silobox/*/*code* ~/Library/*/silobox/*code* 2>/dev/null | tail
which go && time go build -a -o /tmp/ends tests/ends.go && time /tmp/ends 0
LIMIT=30 MOST=30 tests/mac.sh $s
# 1798317990
