#!/bin/bash
# Gives containers the devices of tests/usb/devices.py. It plugs them in this computer, for which
# it needs root and the module vhci_hcd: tests/usb.sh [path of silobox]
cd "$(dirname "$0")" || exit
silobox=$(realpath "${1:-../target/release/silobox}")
failed=0
result() {
    if [ "$2" = 0 ]; then echo "good   $1"; else echo "FAILED $1: $2"; failed=$((failed + 1)); fi
}
check() {
    echo "--- $2"
    "$silobox" run --rm --usb "$1" -v "$PWD/usb:/tests:ro" test-usb python /tests/check.py "$2"
    result "$2" $?
}
attach() { sudo usbip attach -r 127.0.0.1 -b "$1"; }

sudo modprobe vhci_hcd || exit
# Without this, only root could open them.
sudo tee /etc/udev/rules.d/99-silobox-tests.rules >/dev/null <<'END'
SUBSYSTEM=="usb", ATTR{idVendor}=="1209", MODE="0666"
KERNEL=="hidraw*", ATTRS{idVendor}=="1209", MODE="0666"
KERNEL=="ttyACM*", ATTRS{idVendor}=="1209", MODE="0666"
END
sudo udevadm control --reload
python3 usb/devices.py &
server=$!
trap 'kill $server; sudo rm /etc/udev/rules.d/99-silobox-tests.rules' EXIT
sleep 1
folder=$(mktemp -d)
printf 'FROM python:3-alpine\nRUN apk add --no-cache libusb && pip install --no-cache-dir pyusb pyserial\n' >"$folder/Dockerfile"
"$silobox" build -t test-usb "$folder" || exit
for place in 1-1 1-2 1-3 1-4; do attach $place; done
sleep 3
"$silobox" usb
check 1209:0001 loop
check 1209:0002 reports
check 1209:0001 speed
echo "--- the same without a container"
python3 -m venv "$folder/python" && "$folder/python/bin/pip" install -q pyusb
"$folder/python/bin/python" usb/check.py speed
check 1209:0003 serial
echo "--- away"
"$silobox" run -d --name test-away --usb 1209:0001 -v "$PWD/usb:/tests:ro" test-usb python /tests/check.py away
for _ in $(seq 60); do
    "$silobox" logs test-away | grep -q 'plug it in' && break
    sleep 1
done
sleep 2
attach 1-1
code=$("$silobox" wait test-away)
"$silobox" logs test-away
result away "$code"
"$silobox" rm -f test-away
echo "$failed failed"
exit $((failed != 0))
