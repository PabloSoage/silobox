s=target/release/silobox
for i in golang:1-alpine; do $s pull $i >/dev/null 2>&1; done
for i in 1 2 3; do
  $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c 'go build -o /ends /ends.go; sha1sum /ends; for i in 1 2 3 4 5; do /ends; done' > /tmp/o 2>&1 &
  p=$!; n=0
  while kill -0 $p 2>/dev/null && [ $n -lt 150 ] && ! grep -q "TMP thread" /tmp/o; do sleep 1; n=$((n+1)); done
  echo "$i: $n $(tail -c 14000 /tmp/o)"
  pkill -9 silobox
done
# 1798316112
