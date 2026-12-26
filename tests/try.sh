s=target/release/silobox
for i in golang:1-alpine; do $s pull $i >/dev/null 2>&1; done
$s run -d --name g -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sleep 9999
$s exec g go build -o /ends /ends.go
for i in 1 2 3 4 5 6 7 8 9; do
  $s exec g /ends > /tmp/o 2>&1 &
  p=$!; n=0
  while kill -0 $p 2>/dev/null && [ $n -lt 60 ]; do sleep 1; n=$((n+1)); done
  echo "$i: $n $(tail -c 9000 /tmp/o)"
  if [ $n = 60 ]; then echo; echo LOGS; $s logs g 2>&1 | tail -c 9000; break; fi
done
$s cp g:/ends /tmp/ends; shasum /tmp/ends
$s rm -f g >/dev/null; pkill -9 silobox
# 1798315721
