s=target/release/silobox
for i in golang:1-alpine postgres:17-alpine; do $s pull $i >/dev/null 2>&1; done
one() { echo "--- $*" | cut -c1-150; perl -e 'alarm 200; exec @ARGV' "$@" 2>&1 | tail -c ${SIZE:-3000}; echo "= ${PIPESTATUS[0]}"; }
one $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c "time go build -o /ends /ends.go && time /ends; time go build -o /ends /ends.go"
SILOBOX_TRACE=faults one $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c "go run /ends.go"
one $s run -e POSTGRES_PASSWORD=x postgres:17-alpine sh -c 'docker-entrypoint.sh postgres & sleep 6; psql -U postgres -Atc "select count(*) from generate_series(1,1000000)"; pgbench -U postgres -i -q; pgbench -U postgres -T 5 -c 4; kill %1; wait'
LIMIT=30 MOST=30 tests/mac.sh $s
# 1798313441
