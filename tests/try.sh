s=target/release/silobox
$s pull golang:1-alpine >/dev/null 2>&1
for i in 1 2 3 4 5 6 7; do
SILOBOX_TRACE=faults $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c 'go build -o /ends /ends.go; for i in 1 2 3 4 5 6; do /ends; done' > /tmp/o 2>&1
grep -v "ownload\|^TMP .*: \[" /tmp/o | cut -c1-900 | sort | uniq -c | head -30
done
ls ~/Library/Logs/DiagnosticReports /Library/Logs/DiagnosticReports | grep -i silo
for f in ~/Library/Logs/DiagnosticReports/silobox*; do head -c 6000 "$f"; echo; done | head -300
# 1798319990
