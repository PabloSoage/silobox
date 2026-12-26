s=$PWD/target/release/silobox
$s run alpine true
echo secret > ~/secret; mkdir -p ~/open
sleep 1000 & p=$!
(cd /tmp && exec python3 -m http.server 18099 --bind 127.0.0.1 >/dev/null 2>&1) &
sleep 1
$s run -v $PWD/tests/outside.c:/o.c:ro alpine sh -c "apk add -q gcc musl-dev && gcc -static -O1 -o /o /o.c && /o $HOME/secret $HOME/open 18099 $p; echo ended \$?"
ls -la ~/open; cat ~/secret; kill $p
echo "== volumes"
$s run -d --name pg -e POSTGRES_PASSWORD=x -v pgdata:/var/lib/postgresql/data postgres:17-alpine >/dev/null 2>&1
q() { $s exec pg psql -U postgres -Atc "$1" 2>&1; }
for i in $(seq 60); do q "select 1" | grep -qx 1 && sleep 2 && q "select 1" | grep -qx 1 && break; sleep 0.5; done
q "create table t as select generate_series(1,100000) as a"; q "insert into t values (7)"
pkill -9 -f "supervise linux"; sleep 2; $s ps -a
$s start pg; for i in $(seq 60); do q "select 1" | grep -qx 1 && break; sleep 0.5; done
q "select count(*), sum(a) from t"; $s logs pg | tail -4; $s rm -f pg; $s volume rm pgdata
echo "== ui"
$s run -d --name shown alpine sh -c 'while :; do date; sleep 1; done'
cat > /tmp/ui.py <<'E'
import os,pty,sys,time,select,struct,fcntl,termios,re
pid,fd=pty.fork()
if pid==0: os.environ['TERM']='xterm-256color'; os.execv(sys.argv[1],[sys.argv[1],'ui'])
fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack('HHHH',40,140,0,0))
out=b''
def go(t):
    global out
    end=time.time()+t
    while time.time()<end:
        if select.select([fd],[],[],0.1)[0]:
            try: out+=os.read(fd,65536)
            except OSError: return
go(4); a=len(out); os.write(fd,b'q'); t=time.time(); _,st=os.waitpid(pid,0)
text=re.sub(rb'\x1b\[[0-9;?]*[A-Za-z]',b' ',out[:a]).decode(errors='replace')
print('bytes',a,'code',st,'after',round(time.time()-t,2)); print(re.sub(r'[ \n]+',' ',text)[:1500])
E
python3 /tmp/ui.py $s
perl -e 'alarm 3; exec @ARGV' $s watch | head -2 | cut -c1-600
$s stats --no-stream
echo "== gui"
cargo build --release --locked -p silobox-gui 2>&1 | tail -3
target/release/silobox-gui > /tmp/g 2>&1 & g=$!
sleep 8; ps -o pid,%cpu,rss,command -p $g; screencapture -x /tmp/window.png; ls -la /tmp/window.png; sips -Z 1400 /tmp/window.png >/dev/null; kill $g; head /tmp/g
$s rm -f shown
# 1798325492
