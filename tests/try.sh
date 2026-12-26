s=target/release/silobox
$s pull golang:1-alpine >/dev/null 2>&1
for i in 1 2 3 4 5 6; do
$s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c 'go build -o /ends /ends.go; for i in 1 2 3 4 5 6; do /ends; done' 2>&1 | grep -v ownload | sort | uniq -c
done
# 1798319010
