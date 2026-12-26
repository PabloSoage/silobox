s=target/release/silobox
$s pull alpine
for i in 1 2 3; do time $s run alpine uname -a; done
time $s run alpine sh -c 'for i in $(seq 500); do /bin/true || echo bad; done; echo done'
LIMIT=20 MOST=15 tests/mac.sh $s
# 1798308512
