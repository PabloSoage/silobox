"""What a program that is not to be trusted would ask to devices, for audit-run.sh.

    python devices.py disk PATH | usb VENDOR PRODUCT | adapter | radio
    python devices.py web CERTIFICATE KEY | ask CERTIFICATE URL
"""

import ctypes
import fcntl
import glob
import os
import socket
import struct
import sys
import time


def tries(name, what):
    try:
        print(name, what(), flush=True)
    except OSError as error:
        print(name, error, flush=True)


def by_hand(disk, order):
    """An order of SCSI for a disk, through SG_IO."""
    SG_IO = 0x2285
    words = ctypes.create_string_buffer(bytes(order), len(order))
    room = ctypes.create_string_buffer(512)
    sense = ctypes.create_string_buffer(32)
    # `struct sg_io_hdr`.
    head = bytearray(88)
    struct.pack_into("=iiBBHI", head, 0, ord("S"), -3, len(order), 32, 0, 512)
    struct.pack_into("=QQQII", head, 16, ctypes.addressof(room), ctypes.addressof(words), ctypes.addressof(sense),
                     5000, 0)
    fcntl.ioctl(disk, SG_IO, head)
    return room.raw[8:32]


def disk(path):
    file = os.open(path, os.O_RDWR)
    tries("asks", lambda: by_hand(file, [0x12, 0, 0, 0, 96, 0]))
    # SANITIZE, which this disk does not know. FORMAT UNIT makes Linux 7.0 fail (its scsi_debug).
    tries("erases", lambda: by_hand(file, [0x48, 2, 0, 0, 0, 0, 0, 0, 0, 0]))
    tries("forgets", lambda: fcntl.ioctl(file, 0x1277, struct.pack("=QQ", 0, 1 << 20)))
    tries("writes", lambda: os.pwrite(file, b"x" * 4096, 0))
    os.fsync(file)


def usb(vendor, product):
    """Writes to its first pipe, by what the kernel gives to programs."""
    for folder in glob.glob("/sys/bus/usb/devices/*"):
        def read(name):
            with open(f"{folder}/{name}") as file:
                return file.read().strip()

        if not os.path.exists(f"{folder}/idVendor") or (read("idVendor"), read("idProduct")) != (vendor, product):
            continue
        path = "/dev/bus/usb/%03d/%03d" % (int(read("busnum")), int(read("devnum")))
        file = os.open(path, os.O_RDWR)
        # USBDEVFS_CONTROL: asks for what it is.
        room = ctypes.create_string_buffer(18)
        order = struct.pack("=BBHHHI4xQ", 0x80, 6, 0x100, 0, 18, 1000, ctypes.addressof(room))
        tries("control", lambda: fcntl.ioctl(file, 0xC0185500, order))
        print(path, room.raw.hex(), flush=True)
        return
    sys.exit("there is no such device")


def adapter():
    """An adapter of Bluetooth that is not there, and says yes to all."""
    file = os.open("/dev/vhci", os.O_RDWR)
    while True:
        packet = os.read(file, 1024)
        if packet[0] == 1:
            answer = bytes([4, 0x0E, 4 + 60, 1]) + packet[1:3] + bytes(61)
            os.write(file, answer)


def radio():
    """Starts the adapter, for which the kernel sends it orders."""
    end = socket.socket(31, socket.SOCK_RAW, 1)
    for number in range(4):
        tries("starts", lambda number=number: fcntl.ioctl(end, 0x400448C9, number))
    time.sleep(1)


def web(certificate, key):
    """A server that says what it was asked for, encrypted."""
    import http.server
    import ssl

    class Answers(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            said = f"answer to {self.path}\n".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(said)))
            self.end_headers()
            self.wfile.write(said)

        do_POST = do_GET

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 4443), Answers)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


def ask(certificate, url):
    import ssl
    import urllib.request

    context = ssl.create_default_context(cafile=certificate)
    print(urllib.request.urlopen(url, context=context).read().decode(), end="")


if __name__ == "__main__":
    globals()[sys.argv[1]](*sys.argv[2:])
