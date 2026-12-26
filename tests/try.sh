s=target/release/silobox
for i in golang:1-alpine node:22-alpine node:22-slim; do $s pull $i >/dev/null 2>&1; done
one() { echo "--- $*" | cut -c1-150; perl -e 'alarm 100; exec @ARGV' "$@" 2>&1 | tail -c ${SIZE:-3000}; echo "= ${PIPESTATUS[0]}"; }
SILOBOX_TRACE=faults one $s run golang:1-alpine sh -c 'go tool -n compile; $(go tool -n compile) -V=full'
one $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c "time go build -o /ends /ends.go && time /ends"
cat > /tmp/b.js <<'E'
const t=(n,f)=>{const a=process.hrtime.bigint();const r=f();console.log(n,Number(process.hrtime.bigint()-a)/1e6,'ms',r)};
t('fib',()=>{const f=n=>n<2?n:f(n-1)+f(n-2);return f(32)});
t('sort',()=>{const a=Array.from({length:3e5},(_, i)=>(i*7919)%1000003);a.sort((x,y)=>x-y);return a[5]});
t('json',()=>{let s=0;for(let i=0;i<2000;i++)s+=JSON.stringify(JSON.parse('{"a":[1,2,3],"b":{"c":"d"}}')).length;return s});
t('hash',()=>{const c=require('crypto');let h='';for(let i=0;i<20000;i++)h=c.createHash('sha256').update(h+i).digest('hex');return h.slice(0,8)});
t('gc',()=>{let k=0;for(let i=0;i<200;i++){const a=[];for(let j=0;j<10000;j++)a.push({j,s:'x'+j});k+=a.length}return k});
E
node --version && node /tmp/b.js
SILOBOX_TRACE=faults SIZE=1500 one $s run -v /tmp/b.js:/b.js:ro node:22-alpine node /b.js
one $s run -v /tmp/b.js:/b.js:ro node:22-slim node /b.js
SILOBOX_TRACE=faults SIZE=1500 one $s run node:22-slim node /b.js
for i in alpine slim; do time $s run node:22-$i node -e 0; done
time node -e 0
# 1798312935
