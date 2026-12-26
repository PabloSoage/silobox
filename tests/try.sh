s=target/release/silobox
$s pull golang:1-alpine >/dev/null 2>&1
for i in 1 2 3 4 5 6 7 8; do
$s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c 'go build -o /ends /ends.go; for i in 1 2 3 4 5 6 7 8 9; do /ends; done' > /tmp/o 2>&1 &
  p=$!; n=0
  while kill -0 $p 2>/dev/null && [ $n -lt 120 ]; do sleep 1; n=$((n+1)); done
  echo "$i: $n"
  [ $n = 120 ] && { pkill -9 silobox; echo HANG; }
grep -v "ownload\|^TMP .*: \[\|ended with 9" /tmp/o | cut -c1-900 | sort | uniq -c | tail -30
[ $n = 120 ] && break
done
sleep 5
cat > /tmp/r.py <<'E'
import json,glob,os
for f in sorted(glob.glob(os.path.expanduser('~/Library/Logs/DiagnosticReports/silobox*'))+glob.glob('/Library/Logs/DiagnosticReports/silobox*'))[-4:]:
    t=open(f).read(); d=json.loads(t[t.index('\n'):])
    print('==',f,d.get('exception'),d.get('termination'),d.get('asi'))
    for i,th in enumerate(d['threads']):
        print(i,'TRIGGERED' if th.get('triggered') else '')
        for fr in th['frames'][:22]:
            print('   ',d['usedImages'][fr['imageIndex']].get('name'),hex(fr['imageOffset']),fr.get('symbol'),fr.get('symbolLocation'))
E
python3 /tmp/r.py
# 1798323288
