#!/bin/bash
# Checks that containers use the hardware that is not USB. Usage: tests/hardware.sh SILOBOX, as a user that is in the
# group 9100, with the module of tests/hardware in Linux, and `use` made beside it. Only for computers to throw away.
s=$1 failed=0
here=$(cd "$(dirname "$0")" && pwd)
check() { # name, wanted, got
    # shellcheck disable=SC2053
    if [[ $3 == $2 ]]; then echo "ok   $1"; else echo "FAIL $1: wanted [$2], got [$3]"; failed=1; fi
}
run() { "$s" run --rm -v "$here/hardware:/t:ro" "$@" 2>&1 | grep -v "nothing limits"; }
all=(--hardware uio --hardware jtag --hardware gpio --hardware i2c --hardware spi --hardware pwm)
"$s" hardware
"$s" run --rm alpine true >/dev/null 2>&1
check "the list" "*uio*axi_sim*" "$("$s" hardware)"
check "outside" "axi jtag gpio i2c spi pwm " "$("$here/hardware/use")"
check "all" "axi jtag gpio i2c spi pwm " "$(run "${all[@]}" alpine /t/use)"
check "as another user" "axi jtag gpio i2c spi *" "$(run "${all[@]}" -u 1000 alpine /t/use)"
if [ -z "$SILOBOX_PLAIN" ]; then
    check "nothing without asking for it" "(axi: *) (jtag: *) (gpio: *) (i2c: *) (spi: *) (pwm: *) " "$(run alpine /t/use)"
    check "only what is asked for" "axi (jtag: *) (gpio: *) (i2c: *) (spi: *) (pwm: *) " "$(run --hardware uio alpine /t/use)"
    file=$("$s" hardware -q | grep '^i2c=' | tail -n 1)
    check "only one" "/dev/${file#*=}" "$(run --hardware "$file" alpine sh -c 'ls /dev/i2c-*')"
    check "a file" "axi (jtag: *" "$(run --device /dev/uio0 alpine /t/use)"
    check "the rest of /sys is closed" "*ead-only*" "$(run "${all[@]}" alpine sh -c 'echo 1 > /sys/kernel/profiling')"
    # Who is not in the group of the files.
    check "somebody else" "*your user cannot use*axi: Permission*" "$(sudo setpriv --reuid "$(id -u)" --regid "$(id -g)" --clear-groups env HOME="$HOME" XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" PATH="$PATH" "$s" run --rm -v "$here/hardware:/t:ro" --hardware uio alpine /t/use 2>&1)"
fi
check "one that is not there" "*no gpio gpiochip77*" "$(run --hardware gpio=gpiochip77 alpine true)"
check "no such kind" "*not a kind of hardware*" "$(run --hardware disk alpine true)"
check "not in a sandbox" "*does not go with*" "$(run --sandbox --hardware uio alpine true)"
printf 'services:\n  a:\n    image: alpine\n    command: /t/use\n    volumes: ["%s:/t:ro"]\n    x-hardware: [uio, gpio]\n' "$here/hardware" > /tmp/hw-compose.yml
check "compose" "*axi *gpio*" "$("$s" compose -f /tmp/hw-compose.yml up 2>&1)"
"$s" compose -f /tmp/hw-compose.yml down >/dev/null 2>&1
exit $failed