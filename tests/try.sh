s=target/release/silobox
j=$(grep -o 'eclipse-temurin[^ "]*' tests/mac.sh | head -1)
for i in golang:1-alpine postgres:17-alpine $j; do $s pull $i >/dev/null 2>&1; done
one() { echo "--- $*" | cut -c1-150; perl -e 'alarm 200; exec @ARGV' "$@" 2>&1 | tail -c ${SIZE:-3000}; echo "= ${PIPESTATUS[0]}"; }
for i in 1 2 3; do SIZE=300 one $s run $j java -version; done
SILOBOX_TRACE=1 $s run $j java -version > /tmp/o 2>&1
grep -E " \[(9|10|11|25)\] " /tmp/o | cut -c1-140 | tail -70; grep -iE "error|version" /tmp/o | cut -c1-200 | tail -5
one $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c "time go build -o /ends /ends.go && time /ends; time go build -o /ends /ends.go"
SILOBOX_TRACE=faults one $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c "go run /ends.go"
SIZE=1500 one $s run -e PGUSER=postgres -e PGDATABASE=postgres -e POSTGRES_PASSWORD=x postgres:17-alpine sh -c 'docker-entrypoint.sh postgres >/dev/null 2>&1 & sleep 6; pgbench -i -q; pgbench -T 5 -c 4; kill %1; wait'
LIMIT=30 MOST=30 tests/mac.sh $s
# 1798314028
