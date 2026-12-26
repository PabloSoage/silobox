s=target/release/silobox
$s pull golang:1-alpine >/dev/null 2>&1
sed 's/		run.Run()/		run.Stderr = os.Stderr; run.Run()/' tests/ends.go > /tmp/ends.go
for i in 1 2 3 4 5 6 7 8; do
$s run -v /tmp/ends.go:/ends.go:ro golang:1-alpine sh -c 'go build -o /ends /ends.go; export GODEBUG=schedtrace=2000,scheddetail=1; for i in 1 2 3 4 5 6 7 8 9; do /ends; done' > /tmp/o 2>&1 &
  p=$!; n=0
  while kill -0 $p 2>/dev/null && [ $n -lt 120 ]; do sleep 1; n=$((n+1)); done
  echo "$i: $n"
  [ $n = 120 ] && { pkill -9 silobox; echo HANG; }
grep -v "ownload\|^TMP .*: \[\|ended with 9" /tmp/o | cut -c1-900 | tail -90
grep -q "mistake\|wrong" /tmp/o && break; [ $n = 120 ] && break
done
# 1798322862
