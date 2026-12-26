s=target/release/silobox
j=eclipse-temurin:21-alpine
for i in golang:1-alpine $j; do $s pull $i >/dev/null 2>&1; done
one() { echo "--- $*" | cut -c1-150; perl -e 'alarm 100; exec @ARGV' "$@" 2>&1 | tail -c ${SIZE:-3000}; echo "= ${PIPESTATUS[0]}"; }
SIZE=300 one $s run $j java -version
$s run -d --name g -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sleep 9999
SIZE=300 one $s exec g sh -c "time go build -o /ends /ends.go; time go build -o /ends /ends.go; time /ends; time /ends 0; time go version; time /bin/true"
$s rm -f g >/dev/null
SILOBOX_TRACE=faults one $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c "go version; go version; go build -o /ends /ends.go; /ends 0; /ends 0; echo ---; go build -o /ends /ends.go"
for i in 1 2 3 4 5 6; do
  $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c "go run /ends.go" > /tmp/o 2>&1 &
  p=$!; n=0
  while kill -0 $p 2>/dev/null && [ $n -lt 80 ]; do sleep 1; n=$((n+1)); done
  echo "$i: $n $(tail -c 200 /tmp/o)"
  if [ $n = 80 ]; then
    ps -A -o pid,stat,%cpu,time,command | grep "[s]ilobox" | cut -c1-120
    for q in $(ps -A -o pid,%cpu,command | grep "[s]ilobox" | sort -k2 -rn | awk '{print $1}' | head -4); do echo "== $q"; sudo sample $q 1 -file /tmp/s >/dev/null 2>&1; sed -n '/Call graph/,/Total number/p' /tmp/s | cut -c1-150 | head -70; done
    kill -9 $p; pkill -9 silobox; break
  fi
done
# 1798314970
