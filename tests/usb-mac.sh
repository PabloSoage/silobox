#!/bin/bash
# Gives containers the devices that the virtual Macs of GitHub have, and a port that is not one. It
# takes the keyboard: only for a computer that is used for nothing else.
#   tests/usb-mac.sh [path of silobox]
cd "$(dirname "$0")" || exit 1
s=$(cd .. && pwd)/${1:-target/release/silobox}; failed=0
folder=$(mktemp -d)
check() { # the options of the container, and what to check
    local what="${*: -1}"
    echo "--- $what"
    # shellcheck disable=SC2068
    $s run --rm ${@:1:$#-1} -v "$PWD/usb:/tests:ro" test-usb python /tests/check.py $what ||
        { echo "FAILED $what: $?"; failed=$((failed + 1)); }
}
printf 'FROM python:3-alpine\nRUN apk add --no-cache libusb && pip install --no-cache-dir pyusb pyserial\n' > "$folder/file"
$s build -t test-usb -f "$folder/file" usb || exit 1
$s usb
check --usb 05ac:8106 digitizer
$s run --rm --usb all test-usb sh -c 'ls -l /dev/bus/usb/* /dev/hidraw*; cat /sys/bus/usb/devices/*/product'
sudo python3 usb/port.py & sleep 2
check --device /dev/cu.test:/dev/ttyUSB0 'line /dev/ttyUSB0'
sudo "$s" usb take 05ac:8105 || failed=$((failed + 1))
$s usb
# macOS only lets the administrator use it from then on.
sudo "$s" build -t test-usb -f "$folder/file" usb || exit 1
s="sudo $s" check --usb 05ac:8105 taken_keyboard
sudo "$s" usb give 05ac:8105 || failed=$((failed + 1))
$s usb
sudo pkill -f usb/port.py
echo "$failed failed"
[ "$failed" = 0 ]
