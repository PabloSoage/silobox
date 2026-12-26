s=target/release/silobox
for i in golang:1-alpine; do $s pull $i >/dev/null 2>&1; done
$s pull node:22-alpine >/dev/null 2>&1
SILOBOX_TRACE=faults $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c 'go build -o /ends /ends.go; echo NOW; /ends 0; /ends 0; /ends 100; go version; go version; go tool compile -V;echo NOW; go build -a -o /ends /ends.go' 2>&1 | grep -A60 NOW | grep "TMP\|NOW" | cut -c1-200
SILOBOX_TRACE=faults $s run node:22-alpine sh -c 'node -e 0; node -e 0' 2>&1 | grep "TMP"
SILOBOX_TRACE=1 $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c 'go build -o /ends /ends.go; echo NOW; /ends 0; /ends 0' > /tmp/o 2>&1
grep -a -A3000 "^NOW" /tmp/o | grep -a -A900 "\] \[59\] .*/ends" | cut -c1-110 | awk 'NR%1==0' | head -420
# 1798317472
