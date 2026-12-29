"""Uses the devices of `devices.py` from a container, as programs of Linux do.

    python check.py loop|reports|speed|away|taken|serial [PORT]
"""

import errno
import glob
import os
import socket
import struct
import sys
import time

try:
    import fcntl
except ImportError:
    # In Windows, only `speed`, to compare.
    fcntl = None

LIBRARY = os.environ.get("LIBUSB", "libusb-1.0.so.0")
failed = 0


def check(name, good, more=""):
    global failed
    failed += not good
    print("good  " if good else "FAILED", name, more if not good else "", flush=True)


def refuses(name, number, what):
    try:
        got = what()
        check(name, False, f"it gave {got!r}")
    except OSError as error:
        check(name, error.errno == number, error)


def find(product):
    device = present(product)
    if device is None:
        sys.exit(f"there is no device {product}")
    return device


def present(product, vendor=0x1209):
    import usb.backend.libusb1
    import usb.core

    # In Alpine, Python does not know how to look for it.
    backend = usb.backend.libusb1.get_backend(find_library=lambda _: LIBRARY)
    return usb.core.find(idVendor=vendor, idProduct=product, backend=backend)


def order(*what):
    """An order for a disk, as those of USB get them."""
    return (b"USBC" + struct.pack("<IIBBB", 1, 0, 0, 0, len(what)) + bytes(what)).ljust(31, b"\0")


def orders():
    """What a program that is not to be trusted would do with a disk."""
    device = find(1)
    device.set_configuration()
    for what in ((0x28, 0, 0, 0, 0, 9, 0, 0, 1, 0), (0x3B, 5, 0, 0, 0, 0, 0, 2, 0, 0), (0x48, 2)):
        device.write(1, order(*what))
        check("it gets there", bytes(device.read(0x81, 512)) == order(*what))


def closed():
    """The same, when it can only be read."""
    device = find(1)
    device.set_configuration()
    check("its name", device.product == "Loop", device.product)
    refuses("an order", errno.EPIPE, lambda: device.write(1, order(0x3B, 5)))
    refuses("something of its maker", errno.EPIPE, lambda: device.ctrl_transfer(0x40, 1, 0, 0, b"no"))
    refuses("nothing got there", errno.ETIMEDOUT, lambda: device.read(0x81, 512, 200))


def loop():
    device = find(1)
    check("its name", device.product == "Loop", device.product)
    check("its serial number", device.serial_number == "S0001", device.serial_number)
    device.set_configuration()
    check("no driver has it", not device.is_kernel_driver_active(0))
    check("control, out", device.ctrl_transfer(0x40, 1, 0, 0, b"kept" * 30) == 120)
    check("control, in", bytes(device.ctrl_transfer(0xC0, 2, 0, 0, 300)) == b"kept" * 30)
    refuses("control, refused", errno.EPIPE, lambda: device.ctrl_transfer(0xC0, 3, 0, 0, 4))
    for size in (1, 64, 511, 512, 513, 4096, 65536, 1 << 20):
        data = os.urandom(size)
        sent = device.write(1, data, 5000)
        back = b""
        while len(back) < size:
            back += bytes(device.read(0x81, size - len(back), 5000))
        check(f"bulk of {size}", sent == size and back == data)
    device.write(1, b"0123456789")
    check("a part of it", bytes(device.read(0x81, 512)) == b"0123456789")
    refuses("nothing to read", errno.ETIMEDOUT, lambda: device.read(0x81, 512, 200))
    device.write(1, b"after")
    check("after having waited for nothing", bytes(device.read(0x81, 512, 2000)) == b"after")
    device.write(1, b"tell me")
    check("an interrupt", bytes(device.read(0x83, 64, 2000)) == b"me")
    device.read(0x81, 512, 2000)
    device.clear_halt(0x81)
    device.set_interface_altsetting(0, 1)
    data = os.urandom(8 * 512)
    sent = device.write(4, data, 2000)
    back = bytes(device.read(0x84, len(data), 2000))
    check("isochronous", (sent, back) == (len(data), data), f"{sent}, {len(back)}")
    device.set_interface_altsetting(0, 0)
    device.reset()
    raw()


def raw():
    """The calls that libusb does not use."""
    (place,) = [p for p in glob.glob("/sys/bus/usb/devices/*/product") if open(p).read() == "Loop\n"]
    place = os.path.dirname(place)
    numbers = [int(open(f"{place}/{n}").read()) for n in ("busnum", "devnum")]
    file = os.open("/dev/bus/usb/{:03}/{:03}".format(*numbers), os.O_RDWR)
    check("what it says of itself", os.read(file, 4096) == open(f"{place}/descriptors", "rb").read())
    room = bytearray(512)
    import ctypes

    at = ctypes.addressof((ctypes.c_char * 512).from_buffer(room))
    ask = lambda end, size, time: bytearray(struct.pack("IIIxxxxQ", end, size, time, at))
    fcntl.ioctl(file, 0x8004550F, struct.pack("I", 0))
    room[:5] = b"hello"
    sent = fcntl.ioctl(file, 0xC0185502, ask(1, 5, 1000))
    room[:5] = bytes(5)
    came = fcntl.ioctl(file, 0xC0185502, ask(0x81, 512, 1000))
    check("USBDEVFS_BULK", (sent, came, bytes(room[:5])) == (5, 5, b"hello"))
    refuses("and its time", errno.ETIMEDOUT, lambda: fcntl.ioctl(file, 0xC0185502, ask(0x81, 512, 100)))
    os.close(file)


def reports():
    (name,) = [n for n in glob.glob("/sys/class/hidraw/*") if "Reports" in open(f"{n}/device/uevent").read()]
    file = os.open(f"/dev/{os.path.basename(name)}", os.O_RDWR)
    info = fcntl.ioctl(file, 0x80084803, bytes(8))
    check("which device", struct.unpack("IHH", info) == (3, 0x1209, 2), info)
    data = bytes([1]) + os.urandom(31)
    check("a report, out", os.write(file, data) == 32)
    check("a report, in", os.read(file, 64) == data)
    kept = bytes([2]) + os.urandom(7)
    fcntl.ioctl(file, 0xC0084806, kept)
    check("a report that is kept", fcntl.ioctl(file, 0xC0084807, bytes([2]) + bytes(7)) == kept)
    os.close(file)
    # The same through libusb, as if nobody had it.
    device = find(2)
    if device.is_kernel_driver_active(0):
        device.detach_kernel_driver(0)
    data = bytes([1]) + os.urandom(31)
    device.write(1, data)
    check("through libusb", bytes(device.read(0x81, 32, 2000)) == data)
    got = bytes(device.ctrl_transfer(0xA1, 1, 0x302, 0, 8))
    check("a kept one through libusb", got == kept, got)


def line():
    """A port that gives back what it gets, and nothing more."""
    import serial as pyserial

    port = pyserial.Serial(sys.argv[2], 115200, timeout=5)
    for size in (1, 100, 5000):
        data = os.urandom(size)
        port.write(data)
        check(f"there and back, {size}", port.read(size) == data)
    port.baudrate = 9600
    port.write(b"again")
    check("another speed", port.read(5) == b"again")


def digitizer():
    """The one that the virtual computers of macOS have."""
    (name,) = [n for n in glob.glob("/sys/class/hidraw/*") if "Digitizer" in open(f"{n}/device/uevent").read()]
    file = os.open(f"/dev/{os.path.basename(name)}", os.O_RDWR)
    info = fcntl.ioctl(file, 0x80084803, bytes(8))
    check("which device", struct.unpack("IHH", info) == (3, 0x05AC, 0x8106), info)
    size = struct.unpack("I", fcntl.ioctl(file, 0x80044801, bytes(4)))[0]
    got = fcntl.ioctl(file, 0x90044802, struct.pack("I", size) + bytes(4096))
    check("what it says", got[4:6] == bytes([5, 1]) and got[3 + size] == 0xC0, got[:16])
    try:
        kept = fcntl.ioctl(file, 0xC0034807, bytes([2, 0, 0]))
        check("a report that is kept", kept[0] == 2, kept)
    except OSError as error:
        check("a report that is kept", False, error)
    os.set_blocking(file, False)
    refuses("nothing to read", errno.EAGAIN, lambda: os.read(file, 64))


def taken_keyboard():
    """The same, for a keyboard that nobody else has."""
    import usb.backend.libusb1
    import usb.core

    backend = usb.backend.libusb1.get_backend(find_library=lambda _: LIBRARY)
    device = usb.core.find(idVendor=0x05AC, idProduct=0x8105, backend=backend)
    check("no driver has it", not device.is_kernel_driver_active(0))
    device.set_configuration()
    text = bytes(device.ctrl_transfer(0x81, 6, 0x2200, 0, 256))
    check("asked to it", text[:4] == bytes([5, 1, 9, 6]), text)
    refuses("nothing to read", errno.ETIMEDOUT, lambda: device.read(0x81, 8, 300))
    text = bytes(device.ctrl_transfer(0x81, 6, 0x2200, 0, 256))
    check("asked again", text[:4] == bytes([5, 1, 9, 6]), text)


def serial():
    import serial as pyserial
    from serial.tools import list_ports

    name = sys.argv[2] if len(sys.argv) > 2 else None
    if name is None:
        (found,) = [p for p in list_ports.comports() if (p.vid, p.pid) == (0x1209, 3)]
        check("its serial number", found.serial_number == "S0003", found.serial_number)
        name = found.device
    port = pyserial.Serial(name, 115200, timeout=5)
    for size in (1, 100, 5000):
        data = os.urandom(size)
        port.write(data)
        check(f"there and back, {size}", port.read(size) == data)

    def way():
        port.reset_input_buffer()
        port.write(b"speed?\n")
        return port.readline()

    check("its speed", way().startswith(b"115200 8 0 0"), way())
    port.baudrate, port.parity, port.stopbits, port.bytesize = 57600, "E", 2, 7
    check("another way", way().startswith(b"57600 7 2 2"), way())
    port.baudrate = 250000
    check("a strange speed", way().startswith(b"250000 "), way())
    port.dtr, port.rts = False, True
    time.sleep(0.2)
    check("the wires", way().endswith(b" 2\n"), way())
    port.dtr, port.rts = True, False
    time.sleep(0.2)
    # With the driver of Windows for all the ports the second one never goes off.
    check("the other one", way()[-2:] in (b"1\n", b"3\n"), way())
    port.timeout = 0.3
    start = time.monotonic()
    check("nothing to read", port.read(1) == b"" and 0.25 < time.monotonic() - start < 1)
    port.close()
    port = pyserial.Serial(name, 9600, timeout=5)
    port.write(b"again")
    check("open again", port.read(5) == b"again")


def whole():
    """One of those that only come back, however many interfaces it has."""
    (device,) = [d for d in [present(3), present(4)] if d]
    for interface in device.get_active_configuration():
        check(f"interface {interface.bInterfaceNumber} is free", not device.is_kernel_driver_active(interface.bInterfaceNumber))
    data = os.urandom(3000)
    device.write(1, data, 2000)
    back = b""
    while len(back) < len(data):
        back += bytes(device.read(0x81, 4096, 2000))
    check("there and back", back == data)


def taken():
    device = find(4)
    try:
        device.write(1, b"x")
        check("one without driver", False)
    except OSError as error:
        # Windows does not even give it a configuration.
        good = error.errno in (errno.EBUSY, errno.EIO) or "not set" in str(error)
        check("one without driver", good, error)


def speed():
    device = find(1)
    device.set_configuration()
    size, count = 1 << 20, 256
    start = time.monotonic()
    for _ in range(count):
        device.read(0x82, size, 5000)
    took = time.monotonic() - start
    print(f"in: {size * count / took / 1e6:.0f} MB/s")
    data = bytes(size)
    start = time.monotonic()
    for _ in range(count):
        device.write(2, data, 5000)
    took = time.monotonic() - start
    print(f"out: {size * count / took / 1e6:.0f} MB/s")
    start = time.monotonic()
    for _ in range(2000):
        device.write(1, b"x")
        device.read(0x81, 64)
    print(f"there and back: {(time.monotonic() - start) / 2000 * 1e6:.0f} us")


def away():
    """The first device is taken away and plugged in again meanwhile."""
    heard = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 15)
    heard.bind((0, 1))
    heard.settimeout(60)
    device = find(1)
    device.set_configuration()
    place = f"/dev/bus/usb/{device.bus:03}/{device.address:03}"

    def hear(action):
        while True:
            message = heard.recv(65536)
            if message.startswith(action) and b"DEVTYPE=usb_device" in message:
                return message.split(b"\0")

    try:
        device.ctrl_transfer(0x40, 9, 0, 0, b"")
    except OSError:
        pass
    try:
        # It may still have had something to say, but not for ever, and not nothing.
        for _ in range(5):
            last = bytes(device.read(0x81, 512, 30000))
            print(f"read {len(last)} bytes: {last[:16]}")
            if not last:
                break
        check("reading what is not there", False, last)
    except OSError as error:
        check("reading what is not there", error.errno in (errno.ENODEV, errno.EIO), error)
    message = hear(b"remove@")
    check("the news that it is gone", b"PRODUCT=1209/1/100" in message, message)
    check("its file is gone", not os.path.exists(place))
    print("plug it in", flush=True)
    message = hear(b"add@")
    check("the news that it is back", b"PRODUCT=1209/1/100" in message, message)
    # It is told before all of it is ready, also in Linux.
    for left in range(50, 0, -1):
        time.sleep(0.2)
        try:
            device = find(1)
            device.write(1, b"again")
            check("it works again", bytes(device.read(0x81, 512, 2000)) == b"again")
            break
        except (OSError, SystemExit) as error:
            if left == 1:
                check("it works again", False, error)


def emulator():
    """The serial device of the emulator of Android, as one of FTDI, with an echo in the other end."""
    device = present(0x6001, 0x0403)
    if device is None:
        sys.exit("there is no serial device")
    if device.is_kernel_driver_active(0):
        device.detach_kernel_driver(0)
    device.set_configuration()
    check("its name", device.product == "QEMU USB SERIAL", device.product)
    check("its serial number", bool(device.serial_number), device.serial_number)
    device.ctrl_transfer(0x40, 0, 0, 0)
    for size in (1, 60, 5000):
        sent = bytes(i * 7 % 251 for i in range(size))
        got = b""
        for at in range(0, size, 256):
            device.write(2, sent[at : at + 256])
            end = time.monotonic() + 10
            while len(got) < min(at + 256, size) and time.monotonic() < end:
                # The one of the emulator does not tell when something comes: it has to be there.
                time.sleep(0.05)
                packet = bytes(device.read(0x81, 64, 2000))
                # Each packet starts with how the lines are.
                got += packet[2:]
        check(f"there and back, {size}", got == sent, f"{len(got)} bytes")


def main():
    globals()[sys.argv[1]]()
    print(f"{failed} failed")
    sys.exit(failed != 0)


main()
