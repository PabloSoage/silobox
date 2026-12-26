s=target/release/silobox
$s pull alpine
for i in 1 2 3; do time $s run alpine uname -a; done
$s run alpine sh -c 'for i in $(seq 200); do /bin/true || echo bad; done; echo done'
SILOBOX_TRACE=1 $s run alpine sh -c 'ls / | head -3' 2>&1 | tail -40 | cut -c1-300
