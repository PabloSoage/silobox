s=target/release/silobox
uptime
LIMIT=60 bash tests/mac.sh $s 2>&1 | tail -200
$s pull node:22-slim >/dev/null 2>&1; $s pull node:22-alpine >/dev/null 2>&1
cat > /tmp/b.js <<'E'
const c=require('crypto');const t=(n,f)=>{const a=process.hrtime.bigint();f();console.log(n,Number((process.hrtime.bigint()-a)/1000000n))};
const fib=n=>n<2?n:fib(n-1)+fib(n-2);
t('fib',()=>fib(35));t('sort',()=>{const a=[];for(let i=0;i<1e6;i++)a.push(Math.sin(i));a.sort((x,y)=>x-y)});
t('hash',()=>{const h=c.createHash('sha256');const b=Buffer.alloc(1<<20,1);for(let i=0;i<64;i++)h.update(b);h.digest('hex')});
t('gc',()=>{let k;for(let i=0;i<3e6;i++)k={i,a:[i]}});
E
for im in node:22-alpine node:22-slim; do for i in 1 2; do echo "$im"; $s run -v /tmp/b.js:/b.js:ro $im node /b.js | tr '\n' ' '; echo; done
for i in 1 2 3; do ( time $s run $im node -e 0 ) 2>&1 | grep real; done; done
node -v; node /tmp/b.js; for i in 1 2 3; do ( time node -e 0 ) 2>&1 | grep real; done
# 1798324103
