s=target/release/silobox
$s pull alpine
for i in golang:1-alpine postgres:17-alpine node:22-alpine node:22-slim; do $s pull $i >/dev/null 2>&1; done
one() { echo "--- $*" | cut -c1-150; perl -e 'alarm 100; exec @ARGV' "$@" 2>&1 | tail -c ${SIZE:-3000}; echo "= ${PIPESTATUS[0]}"; }
one $s run golang:1-alpine go version
SILOBOX_TRACE=faults one $s run golang:1-alpine go version
one $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c "time go build -o /ends /ends.go && time /ends; time go vet /ends.go"
SILOBOX_TRACE=faults one $s run -e POSTGRES_PASSWORD=x postgres:17-alpine postgres --version
cat > /tmp/b.js <<'E'
const t=(n,f)=>{const a=process.hrtime.bigint();const r=f();console.log(n,Number(process.hrtime.bigint()-a)/1e6,'ms',r)};
t('fib',()=>{const f=n=>n<2?n:f(n-1)+f(n-2);return f(32)});
t('sort',()=>{const a=Array.from({length:3e5},(_, i)=>(i*7919)%1000003);a.sort((x,y)=>x-y);return a[5]});
t('json',()=>{let s=0;for(let i=0;i<2000;i++)s+=JSON.stringify(JSON.parse('{"a":[1,2,3],"b":{"c":"d"}}')).length;return s});
t('hash',()=>{const c=require('crypto');let h='';for(let i=0;i<20000;i++)h=c.createHash('sha256').update(h+i).digest('hex');return h.slice(0,8)});
t('gc',()=>{let k=0;for(let i=0;i<200;i++){const a=[];for(let j=0;j<10000;j++)a.push({j,s:'x'+j});k+=a.length}return k});
E
node --version && node /tmp/b.js
one $s run -v /tmp/b.js:/b.js:ro node:22-alpine node /b.js
one $s run -v /tmp/b.js:/b.js:ro node:22-slim node /b.js
SILOBOX_TRACE=faults SIZE=6000 one $s run node:22-alpine node -e "console.log(6*7)"
time $s run node:22-alpine node -e 0
time $s run --cpus 0.5 alpine sh -c 'i=0; while [ $i -lt 2000000 ]; do i=$((i+1)); done; times'
LIMIT=30 MOST=30 tests/mac.sh $s
# 1798312068
# 1798312081
