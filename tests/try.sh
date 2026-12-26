s=target/release/silobox
$s pull alpine; $s run alpine true
SILOBOX_TRACE=1 $s run alpine uname 2>&1 | tail -60 | cut -c1-900
