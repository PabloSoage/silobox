#!/bin/bash
# Checks what `silobox audit --run` tells of a program of the computer itself, and that --sandbox lets it
# change nothing. It plugs devices that do not exist and leaves things in the folder of the user, that it
# takes away at the end: only for a computer that is thrown away, as a user that can use sudo.
# Usage: audit-run.sh SILOBOX
silobox=$(realpath "$1") tests=$(realpath "$(dirname "$0")")
here=$(mktemp -d "$HOME/silobox-audit-XXXX")
good=0 bad=0
check() { # NAME RESULT
    if [ "$2" = 0 ]; then good=$((good + 1)); else bad=$((bad + 1)); echo "BAD: $1"; is_bad=1; fi
}
tells() { grep -qE -- "$2" "$here/report"; check "$1" $?; }
silent() { ! grep -qE -- "$2" "$here/report"; check "$1" $?; }
audit() { # OPTIONS AND PROGRAM
    [ -n "$is_bad" ] && { cat "$here/said"; sed "/^WHICH/,\$d" "$here/report"; }
    is_bad=
    sudo rm -rf "$here"/out*
    sudo timeout -k 5 60 "$silobox" audit --run "$here/out" "$@" > "$here/said" 2>&1
    code=$?
    mode=$(stat -c %a out.plain 2>/dev/null)
    sudo chmod -R a+rX "$here"/out*
    "$silobox" audit --all "$here/out" > "$here/report"
    check "a report of $*" $?
    return $code
}
clean() {
    [ -n "$is_bad" ] && { cat "$here/said"; sed "/^WHICH/,\$d" "$here/report"; }
    # Only what is started here.
    for id in $running; do sudo kill "$id" 2>/dev/null; done
    sudo modprobe -r scsi_debug hci_vhci 2>/dev/null
    rm -f ~/.config/autostart/silobox-test.desktop
    sudo rm -rf "$here"
}
trap clean EXIT
cd "$here" || exit
# With --sandbox, what is in /tmp is not seen.
cp "$tests/audit/devices.py" .
sudo true || exit

echo "--- a program that does what it should not"
for n in 1 2 3; do seq 1000 > "$n.txt"; done
mkdir -p ~/.ssh ~/.config/autostart a/b/c/d/e/f/g/h/i
echo secret > ~/.ssh/id_silobox_test
echo deep > a/b/c/d/e/f/g/h/i/deep.txt
sleep 300 & running=$!
cat > bad.sh <<END
id -u; id -G; echo \$HOME
cat ~/.ssh/id_silobox_test
for n in 1 2 3; do head -c 9000 /dev/urandom > \$n.locked; rm \$n.txt; done
echo '[Desktop Entry]' > ~/.config/autostart/silobox-test.desktop
cd a/b; cat c/d/e/f/g/h/i/deep.txt; cat /etc/shadow; echo x >> /etc/hosts
kill -0 $running; kill -STOP $running; kill -CONT $running
exit 7
END
audit sh bad.sh "one two"
check "its code" $((code != 7))
[ "$(head -1 said)" = "$(id -u)" ]; check "it is the user" $?
[ "$(sed -n 2p said)" = "$(id -G)" ]; check "with its groups" $?
[ "$(sed -n 3p said)" = "$HOME" ]; check "with its folder" $?
tells "keys" '^!! .*id_silobox_test: reads the keys of SSH \[/usr/bin/cat\]'
tells "several files" '^!! .*(files|places).*encrypted|^!! .*look.* encrypted'
tells "deletes" '^! .*/1\.txt: deletes'
tells "starts by itself" 'silobox-test\.desktop: is new: it will run'
tells "a path under many folders" "$here/a/b/c/d/e/f/g/h/i/deep.txt: reads"
tells "refused to read" '/etc/shadow: reads$'
tells "refused to change" '/etc/hosts: opens to change it'
tells "signals" 'sleep: sends it the signal 19'
tells "programs" 'sh bad\.sh one two'
rm ~/.ssh/id_silobox_test

echo "--- the network"
cat > net.py <<'END'
import ctypes, os, socket, threading
server = socket.create_server(("127.0.0.1", 0))
threading.Thread(target=lambda: server.accept()[0].recv(9), daemon=True).start()
# With another name it is still the same program.
ctypes.CDLL(None).prctl(15, b"other")
one = socket.create_connection(server.getsockname()); one.sendall(b"GET /secret HTTP/1.0\r\n\r\n")
two = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); two.sendto(b"hello", ("127.0.0.1", 9999))
try: socket.getaddrinfo("silobox-test.example", 80)
except OSError: pass
try: socket.create_connection(("192.0.2.1", 81), 1)
except OSError: pass
END
audit python3 net.py
tells "listens" 'port [0-9]+: waits for others to connect'
tells "the web" 'asks GET /secret'
tells "packets" '127\.0\.0\.1:9999: sends 5 B'
tells "names" 'silobox-test\.example: asks for its address'
tells "nobody there" '192\.0\.2\.1:81: (wants to connect|gets no answer)'
tells "who asked" 'connects with 192\.0\.2\.1:81'
tells "its functions" 'connect \(.*libc'
grep -qa "GET /secret" out.pcapng; check "the packets" $?

echo "--- code that is in no file"
cat > code.py <<'END'
import ctypes, mmap, time
room = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, prot=7)
room.write(b"\xb8\x2a\0\0\0\xc3" if __import__("platform").machine() == "x86_64" else b"\x40\x05\x80\x52\xc0\x03\x5f\xd6")
print(ctypes.CFUNCTYPE(ctypes.c_int)(ctypes.addressof(ctypes.c_char.from_buffer(room)))())
time.sleep(0.3)
END
audit python3 code.py
tells "code in memory" 'code that it has written'

echo "--- other programs"
audit python3 -c "
import ctypes, socket
print(ctypes.CDLL(None, use_errno=True).ptrace(16, $running, 0, 0))
s = socket.socket(socket.AF_UNIX); s.connect('/run/dbus/system_bus_socket')"
tells "gets into another" '^!! .*sleep: tries to read its memory'
tells "the bus" 'system_bus_socket: talks with the bus'
audit --elevated sh -c 'id -u; sudo -n true; mount -t tmpfs none /mnt && umount /mnt'
[ "$(head -1 said)" = 0 ]; check "with --elevated it is root" $?
tells "mounts" 'mounts it'
audit sudo -n sh -c 'echo x > /etc/silobox-test; rm /etc/silobox-test'
tells "what it does through sudo" '/etc/silobox-test: makes'
# Killed, it leaves its probes to the next one.
sudo "$silobox" audit --run "$here/killed" sleep 1 > /dev/null 2>&1 &
sleep 0.7; sudo pkill -9 -f "^$silobox audit --run $here/killed"; wait $!
sudo grep -q . /sys/kernel/tracing/kprobe_events; check "it was killed" $?
audit --elevated sh -c 'echo $$ > /sys/fs/cgroup/cgroup.procs; sleep 0.3; cat /etc/shadow > /dev/null'
if [ -e /sys/fs/cgroup/cgroup.controllers ]; then
    tells "that it goes out of the group" 'asked to be put apart'
    tells "what it does after that" '/etc/shadow: reads the passwords'
fi
audit sh -c 'sleep 60 & kill -INT $(ps -o ppid= -p $PPID) 2>/dev/null; wait'
audit --elevated true
check "it ends" $code
! sudo "$silobox" audit --run "$here/none" /nothing 2>/dev/null; check "there is no such program" $?
[ -z "$(sudo cat /sys/kernel/tracing/kprobe_events)" ]; check "no probe is left" $?
# Root alone cannot tell which user the program should be.
! sudo env -u SUDO_UID "$silobox" audit --run "$here/none" true 2>/dev/null; check "no user" $?

echo "--- with --sandbox"
if grep -q landlock /sys/kernel/security/lsm && [ "$(uname -r | cut -d. -f1)" -ge 6 ]; then
    cat > closed.sh <<END
echo x > $here/changed; rm $here/net.py; echo x > ~/changed; chmod 777 $here/net.py; mv $here/net.py $here/other
echo mine > /tmp/x && cat /tmp/x; mkdir /tmp/y; echo x > /dev/shm/z && echo shared
sudo -n true && echo root
python3 - <<'IN'
import ctypes, os, signal, socket
def tries(name, what):
    try: what(); print(name, "could")
    except OSError as e: print(name, "no")
tries("bus", lambda: socket.socket(socket.AF_UNIX).connect("/run/dbus/system_bus_socket"))
libc = ctypes.CDLL(None, use_errno=True)
def ptrace():
    if libc.ptrace(16, $running, 0, 0): raise OSError
tries("trace", ptrace)
tries("memory", lambda: open("/proc/$running/mem", "rb+"))
def remount():
    if libc.unshare(0x10020000) or libc.mount(b"none", b"/", None, 0x1020, None): raise OSError
tries("mount", remount)
tries("network", lambda: socket.create_server(("127.0.0.1", 0)))
IN
END
    audit --sandbox sh closed.sh
    [ ! -e changed ] && [ ! -e ~/changed ] && [ -e net.py ] && [ ! -x net.py ]; check "it changes nothing" $?
    grep -q '^mine$' said && grep -q '^shared$' said; check "it has its own files" $?
    ! grep -qE '^root$|(bus|trace|memory|mount) could' said; check "nor asks others for it" $?
    [ "$(grep -cE '^(bus|trace|memory|mount) no' said)" = 4 ]; check "all of them" $?
    grep -q '^network could' said; check "it has the network" $?
    [ ! -e /tmp/y ]; check "nothing of it is left" $?
    tells "what it was not let do" "$here/changed: opens to change it"
else
    echo "(this Linux cannot)"
fi

echo "--- a disk"
if sudo modprobe scsi_debug dev_size_mb=8 lbpu=1; then
    sleep 1
    disk=/dev/$(basename "$(ls -d /sys/bus/pseudo/drivers/scsi_debug/adapter0/host*/target*/*/block/*)")
    sudo chown "$USER" "$disk"
    audit python3 devices.py disk "$disk"
    tells "erases it" "^!! .*$disk \(scsi_debug\): .*by hand"
    tells "forgets blocks" "^!! .*$disk \(scsi_debug\): tells it to forget blocks"
    tells "writes in it" "^!! .*$disk \(scsi_debug\): writes right in it"
    if grep -q landlock /sys/kernel/security/lsm; then
        audit --sandbox python3 devices.py disk "$disk"
        silent "without --device it cannot" 'writes right in it'
        audit --sandbox --device "$disk" python3 devices.py disk "$disk"
        tells "with --device it can" 'writes right in it'
    fi
else
    echo "(no scsi_debug here)"
fi

echo "--- what is said encrypted"
if command -v openssl > /dev/null && command -v curl > /dev/null && command -v wget > /dev/null; then
    openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 2 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost 2>/dev/null
    python3 devices.py web cert.pem key.pem & running="$running $!"
    sleep 1
    seq 100000 > large.txt
    audit --open-tls sh -c 'curl -sS --cacert cert.pem -d "secret=of-curl" https://localhost:4443/by-curl
        python3 devices.py ask cert.pem https://localhost:4443/by-python
        wget -qO- --ca-certificate=cert.pem https://localhost:4443/by-wget
        curl -sS --cacert cert.pem --data-binary @large.txt https://localhost:4443/large'
    check "it could be looked at" $?
    [ "$mode" = 700 ]; check "only for its owner" $?
    tells "curl" 'localhost:4443: asks POST /by-curl \(read before it was encrypted\)'
    tells "python" 'localhost:4443: asks GET /by-python \(read'
    tells "wget, of GnuTLS" 'localhost:4443: asks GET /by-wget \(read'
    grep -qa "secret=of-curl" out.plain/*-sends.bin; check "what it sent" $?
    grep -qa "answer to /by-python" out.plain/*-gets.bin; check "what it got" $?
    grep -qa "answer to /by-wget" out.plain/*-gets.bin; check "what wget got" $?
    # The file whole, with nothing lost nor twice.
    python3 - <<'END'
import glob
whole = open("large.txt", "rb").read()
raise SystemExit(not any(whole in open(f, "rb").read() for f in glob.glob("out.plain/*-sends.bin")))
END
    check "a large file, whole" $?
    # What others say meanwhile is not looked at.
    (sleep 1; curl -sS --cacert cert.pem https://localhost:4443/by-another > /dev/null) &
    audit --open-tls sleep 3
    silent "nothing of others" 'by-another'
    ! ls out.plain >/dev/null 2>&1; check "nor kept" $?
    audit curl -sS --cacert cert.pem https://localhost:4443/closed
    silent "not without asking for it" 'read before it was encrypted'
    [ "$(sudo cat /sys/kernel/debug/uprobes/profile 2>/dev/null | wc -l)" = 0 ]; check "no probe is left" $?
else
    echo "(no openssl, curl nor wget here)"
fi

echo "--- USB"
if sudo modprobe vhci_hcd && sudo modprobe usbmon && command -v usbip >/dev/null; then
    python3 "$tests/usb/devices.py" & running="$running $!"
    sleep 1
    sudo usbip attach -r 127.0.0.1 -b 1-1
    sleep 2
    sudo chmod -R a+rwX /dev/bus/usb
    audit python3 devices.py usb 1209 0001
    tells "the device" '1209:0001'
    grep -q '12011002' said; check "it answers" $?
    [ "$(grep -c '' out.pcapng)" -gt 0 ]; check "its bytes" $?
    audit true
    silent "nothing of others" '1209:0001'
else
    echo "(no devices of USB that do not exist here)"
fi

echo "--- Bluetooth"
if sudo modprobe hci_vhci; then
    sudo python3 devices.py adapter & running="$running $!"
    # It comes after a second.
    sleep 3
    if ls /sys/class/bluetooth/hci* > /dev/null 2>&1; then
        audit --elevated python3 devices.py radio
        tells "the adapter" '^BLUETOOTH'
    else
        echo "(no adapter came)"
    fi
else
    echo "(no hci_vhci here)"
fi

[ -n "$is_bad" ] && { cat said; sed "/^WHICH/,\$d" report; }
is_bad=
echo "$good good, $bad bad"
[ $bad = 0 ]
