#!/bin/bash
# Checks the networks of a card: macvlan, ipvlan and VLAN. It needs root in Linux, and makes a card and
# another computer of its own: two ends of a cable, one of them in another network.
# Usage: tests/lan.sh SILOBOX
s=$1 failed=0
[ "$(id -u)" = 0 ] || { echo "it needs root"; exit 1; }
clean() {
    "$s" rm -f lan-1 lan-2 lan-3 lan-4; "$s" network rm lan-m lan-i lan-v lan-c_n
    ip netns del sb-far; ip link del sb-card; rm -rf "$folder"
}
folder=$(mktemp -d); trap 'clean >/dev/null 2>&1' EXIT
check() { # name, wanted, got
    # shellcheck disable=SC2053
    if [[ $3 == $2 ]]; then echo "ok   $1"; else echo "FAIL $1: wanted [$2], got [$3]"; failed=1; fi
}
far() { ip netns exec sb-far "$@"; }
ip netns add sb-far && ip link add sb-card type veth peer name sb-end netns sb-far && ip link set sb-card up || exit 1
far ip link set lo up; far ip link set sb-end up; far ip address add 10.77.0.1/24 dev sb-end
far ip link add link sb-end name sb-end.20 type vlan id 20; far ip link set sb-end.20 up; far ip address add 10.78.0.1/24 dev sb-end.20
# Another network behind that computer.
far ip link add sb-more type dummy; far ip link set sb-more up; far ip address add 10.79.0.1/24 dev sb-more
"$s" pull alpine >/dev/null 2>&1
make() { local d=$1; shift; "$s" network create -d "$d" "$@" 2>&1; }
check 'without a card' '*needs -o parent*' "$(make macvlan --subnet 10.77.0.0/24 lan-m)"
check 'without a range' '*needs --subnet*' "$(make macvlan -o parent=sb-card lan-m)"
check macvlan lan-m "$(make macvlan -o parent=sb-card --subnet 10.77.0.0/24 --gateway 10.77.0.1 --ip-range 10.77.0.64/28 lan-m)"
check ipvlan lan-i "$(make ipvlan -o parent=sb-card --subnet 10.77.0.0/24 --gateway 10.77.0.1 lan-i)"
check VLAN lan-v "$(make macvlan -o parent=sb-card.20 --subnet 10.78.0.0/24 lan-v)"
check inspect 'macvlan sb-card.20 *10.78.0.0/24*' "$("$s" network inspect -f '{{.Driver}} {{.Options.parent}} {{json .IPAM.Config}}' lan-v 2>&1)"
up() { "$s" run -d --name "$@" alpine sleep 300 2>&1 >/dev/null; }
up lan-1 --network lan-m; up lan-2 --network lan-m --ip 10.77.0.90 --network-alias two
sees() { # container, address
    "$s" exec "$1" ping -c 1 -W 2 "$2" >/dev/null 2>&1 && echo yes || echo no
}
address() { "$s" inspect -f '{{.NetworkSettings.IPAddress}}' "$1"; }
check 'its address is of the range' 10.77.0.64 "$(address lan-1)"
check 'the one that is said' 10.77.0.90 "$(address lan-2)"
check 'one that is taken' '*has the address*' "$("$s" run --rm --network lan-m --ip 10.77.0.90 alpine true 2>&1)"
check 'one of another network' '*is not for a container*' "$("$s" run --rm --network lan-m --ip 10.78.0.9 alpine true 2>&1)"
check 'it sees the other computer' yes "$(sees lan-1 10.77.0.1)"
check 'and what is behind it' yes "$(sees lan-1 10.79.0.1)"
check 'the other computer sees it' '*1 received*' "$(far ping -c 1 -W 2 10.77.0.90)"
check 'each has its own card' 2 "$(far ip neighbour | grep -E '10.77.0.(64|90) ' | grep -o 'lladdr [^ ]*' | sort -u | wc -l)"
check 'by its name' yes "$(sees lan-1 two)"
check 'a port of the computer is of no use' '*not published*' "$("$s" run --rm --network lan-m -p 5999:80 alpine true 2>&1)"
check 'nothing of the other networks' '0' "$("$s" exec lan-1 sh -c 'ip address | grep -c 172.30')"
check 'connect' '*is of a card*' "$("$s" network connect lan-other lan-1 2>&1)"
check 'the names' 'nameserver*' "$("$s" exec lan-1 cat /etc/resolv.conf)"
up lan-3 --network lan-v
check 'the VLAN sees who is in it' yes "$(sees lan-3 10.78.0.1)"
# Its packets have the number, and it does not see those without it.
"$s" exec -u 0 lan-3 ip address add 10.77.0.99/24 dev eth0 2>/dev/null
check 'and nobody else' no "$(sees lan-3 10.77.0.1)"
check 'one in use stays' '*is used by*' "$("$s" network rm lan-v 2>&1)"
"$s" rm -f lan-1 lan-2 lan-3 >/dev/null 2>&1
# Linux does not let both kinds have the same card at once.
up lan-4 --network lan-i
check 'ipvlan sees the other computer' yes "$(sees lan-4 10.77.0.1)"
check 'with the address of the card' "$(cat /sys/class/net/sb-card/address)" "$("$s" exec lan-4 cat /sys/class/net/eth0/address)"
"$s" rm -f lan-4 >/dev/null 2>&1
"$s" network rm lan-v >/dev/null 2>&1
check 'nothing is left of the VLAN' gone "$([ -e /sys/class/net/sb-card.20 ] || echo gone)"
ip link add link sb-card name sb-card.20 type vlan id 20
make macvlan -o parent=sb-card.20 --subnet 10.78.0.0/24 lan-v >/dev/null; "$s" run --rm --network lan-v alpine true; "$s" network rm lan-v >/dev/null
check 'one that somebody had made stays' here "$([ -e /sys/class/net/sb-card.20 ] && echo here)"
cat > "$folder/compose.yaml" <<'C'
name: lan-c
services:
  one: {image: alpine, command: ip address show eth0, networks: {n: {ipv4_address: 10.77.0.33}}}
networks:
  n:
    driver: macvlan
    driver_opts: {parent: sb-card}
    ipam: {config: [{subnet: 10.77.0.0/24, gateway: 10.77.0.1}]}
C
check compose '*10.77.0.33/24*' "$("$s" compose -f "$folder/compose.yaml" up 2>&1)"
"$s" compose -f "$folder/compose.yaml" down >/dev/null 2>&1
exit $failed
