"""Devices of USB that do not exist, for the tests: a server of USB/IP.

    python devices.py [PORT]

A computer that attaches them has them as if they were plugged in:

    1-1  1209:0001  two ways of bulk and one of interrupts, and in its other form, isochronous ones
    1-2  1209:0002  reports, as the ones of a control or a security key
    1-3  1209:0003  a serial port
    1-4  1209:0004  something for which nobody has a driver

What is sent to them comes back. The request 0x40/9 to the first one takes it away.
"""

import collections
import socket
import struct
import sys
import threading

VENDOR = 0x1209
SPEED = 3  # 480 Mbit/s
STALL, GONE, UNLINKED = -32, -108, -104


def text(value):
    data = value.encode("utf-16le")
    return bytes([len(data) + 2, 3]) + data


def interface(number, form, ends, kind, name=0):
    return bytes([9, 4, number, form, ends, *kind, name])


def end(address, kind, size, interval):
    return struct.pack("<BBBBHB", 7, 5, address, kind, size, interval)


def configuration(count, *parts):
    body = b"".join(parts)
    return struct.pack("<BBHBBBBB", 9, 2, 9 + len(body), count, 1, 0, 0x80, 50) + body


class Pipe:
    """Bytes that go in by one end and out by another one."""

    def __init__(self):
        self.data = collections.deque()
        self.waiting = collections.deque()


class Device:
    kind = (0, 0, 0)
    version = 0x0200

    def __init__(self, product, name):
        self.product, self.name = product, name
        self.pipes = collections.defaultdict(Pipe)
        self.send = None
        self.lock = threading.Lock()

    def reset(self):
        self.pipes.clear()

    def descriptor(self):
        return struct.pack(
            "<BBHBBBBHHHBBBB", 18, 1, self.version, *self.kind, 64, VENDOR, self.product, 0x100, 1, 2, 3, 1
        )

    def texts(self, which):
        names = {1: "silobox tests", 2: self.name, 3: f"S{self.product:04d}"}
        return text(names[which]) if which in names else None

    def control(self, setup, data):
        """Returns what to answer, or None to refuse it."""
        how, what, value, index, size = struct.unpack("<BBHHH", setup)
        if (how, what) in ((0x80, 6), (0x81, 6)):
            found = self.describe(value >> 8, value & 0xFF)
            return found if found is None else found[:size]
        if (how, what) == (0x80, 8):
            return b"\1"
        if (how, what) == (0x80, 0) or (how, what) == (0x82, 0):
            return b"\0\0"
        if how in (0, 1, 2) and what in (1, 3, 9, 11):
            return b""
        return self.request(how, what, value, index, data, size)

    def describe(self, kind, which):
        if kind == 1:
            return self.descriptor()
        if kind == 2 and which == 0:
            return self.configuration()
        if kind == 3:
            return b"\4\3\x09\4" if which == 0 else self.texts(which)
        return None

    def request(self, how, what, value, index, data, size):
        return None

    # Bytes for an end, and what it does with them.
    def give(self, address, data):
        self.leave(address | 0x80, data)

    def leave(self, address, data):
        """Has bytes ready at an end."""
        pipe = self.pipes[address]
        pipe.data.append(data)
        self.flush(address)

    def flush(self, address):
        pipe = self.pipes[address]
        while pipe.waiting and pipe.data:
            number, size = pipe.waiting[0]
            out = pipe.data[0]
            if len(out) > size:
                pipe.data[0] = out[size:]
                out = out[:size]
            else:
                pipe.data.popleft()
            pipe.waiting.popleft()
            self.send(number, 0, out)

    def take(self, address, number, size):
        self.pipes[address].waiting.append((number, size))
        self.flush(address)


class Loop(Device):
    """All the kinds of transfers, for whom has the whole device."""

    kind = (0xFF, 0, 0)
    version = 0x0210
    GUID = "{6C0C2A1E-6A9B-4E0C-9C5B-1D3F1A5B7E11}"
    MUCH = bytes(range(256)) * 4096

    def __init__(self):
        super().__init__(1, "Loop")
        self.kept = b""

    def configuration(self):
        ends = end(1, 2, 512, 0) + end(0x81, 2, 512, 0) + end(2, 2, 512, 0) + end(0x82, 2, 512, 0)
        ends += end(0x83, 3, 64, 4)
        streams = end(4, 1, 512, 1) + end(0x84, 1, 512, 1)
        return configuration(
            1,
            interface(0, 0, 5, (0xFF, 0, 0)) + ends,
            interface(0, 1, 7, (0xFF, 0, 0)) + ends + streams,
        )

    def windows(self):
        """What tells Windows to use WinUSB: the descriptors 2.0 of Microsoft."""
        name = "DeviceInterfaceGUIDs\0".encode("utf-16le")
        value = (self.GUID + "\0\0").encode("utf-16le")
        kind = struct.pack("<HH8s8s", 20, 3, b"WINUSB", b"")
        guid = struct.pack("<HHHH", 10 + len(name) + len(value), 4, 7, len(name)) + name
        guid += struct.pack("<H", len(value)) + value
        whole = 10 + len(kind) + len(guid)
        return struct.pack("<HHIH", 10, 0, 0x06030000, whole) + kind + guid

    def describe(self, kind, which):
        if kind == 15:
            platform = bytes.fromhex("df60ddd88945c74c9cd2659d9e648a9f")
            own = struct.pack("<BBBB16sIHBB", 28, 16, 5, 0, platform, 0x06030000, len(self.windows()), 0x20, 0)
            return struct.pack("<BBHB", 5, 15, 5 + len(own), 1) + own
        return super().describe(kind, which)

    def request(self, how, what, value, index, data, size):
        if (how, what, index) == (0xC0, 0x20, 7):
            return self.windows()[:size]
        if (how, what) == (0x40, 1):
            self.kept = data
            return b""
        if (how, what) == (0xC0, 2):
            return self.kept[:size]
        if (how, what) == (0x40, 9):
            raise ConnectionError("taken away")
        return None

    def give(self, address, data):
        if address == 1:
            self.leave(0x81, data)
            # A few of them also as interrupts.
            if data.startswith(b"tell "):
                self.leave(0x83, data[5:])
        elif address == 4:
            self.leave(0x84, data)
        # What goes to the second is only counted.

    def take(self, address, number, size):
        if address == 0x82:
            repeated = self.MUCH * (size // len(self.MUCH) + 1)
            self.send(number, 0, repeated[:size])
        else:
            super().take(address, number, size)


class Reports(Device):
    """Report 1 comes back, report 2 is kept, and report 3 is what a control tells."""

    REPORT = bytes.fromhex(
        "06a0ff0901a101"
        "150026ff007508"
        "8501951f0902810209039102"
        "850295070904b102"
        "850395030905810 2c0".replace(" ", "")
    )

    def __init__(self):
        super().__init__(2, "Reports")
        self.kept = bytes([2, 1, 2, 3, 4, 5, 6, 7])

    def hid(self):
        return struct.pack("<BBHBBBH", 9, 0x21, 0x111, 0, 1, 0x22, len(self.REPORT))

    def configuration(self):
        ends = end(0x81, 3, 32, 4) + end(1, 3, 32, 4)
        return configuration(1, interface(0, 0, 2, (3, 0, 0)) + self.hid() + ends)

    def describe(self, kind, which):
        if kind == 0x22:
            return self.REPORT
        if kind == 0x21:
            return self.hid()
        return super().describe(kind, which)

    def request(self, how, what, value, index, data, size):
        if (how, what) == (0x21, 9):
            if value == 0x302:
                self.kept = data
            elif value == 0x201:
                self.give(1, data)
            return b""
        if (how, what, value) == (0xA1, 1, 0x302):
            return self.kept[:size]
        if (how, what, value) == (0xA1, 1, 0x103):
            return b"\3abc"[:size]
        if (how, what) in ((0x21, 10), (0x21, 11)):
            return b""
        return None


class Serial(Device):
    """A port that says what it is told, and its speed when it is told `speed?`."""

    kind = (2, 0, 0)

    def __init__(self):
        super().__init__(3, "Serial")
        self.line = struct.pack("<IBBB", 9600, 0, 0, 8)
        self.lines = 0

    def configuration(self):
        extra = bytes([5, 0x24, 0, 0x10, 1, 5, 0x24, 1, 0, 1, 4, 0x24, 2, 2, 5, 0x24, 6, 0, 1])
        return configuration(
            2,
            interface(0, 0, 1, (2, 2, 1)) + extra + end(0x83, 3, 16, 9),
            interface(1, 0, 2, (10, 0, 0)) + end(1, 2, 512, 0) + end(0x81, 2, 512, 0),
        )

    def request(self, how, what, value, index, data, size):
        if (how, what) == (0x21, 0x20):
            self.line = data
            return b""
        if (how, what) == (0xA1, 0x21):
            return self.line
        if (how, what) == (0x21, 0x22):
            self.lines = value
            return b""
        return b"" if how == 0x21 else None

    def give(self, address, data):
        if data.strip() == b"speed?":
            speed, stop, parity, bits = struct.unpack("<IBBB", self.line)
            data = f"{speed} {bits} {parity} {stop} {self.lines}\n".encode()
        self.leave(0x81, data)


class Strange(Device):
    kind = (0xFF, 0, 0)

    def __init__(self):
        super().__init__(4, "Strange")

    def configuration(self):
        return configuration(1, interface(0, 0, 2, (0xFF, 0, 0)) + end(1, 2, 512, 0) + end(0x81, 2, 512, 0))


DEVICES = {f"1-{i + 1}": one() for i, one in enumerate((Loop, Reports, Serial, Strange))}


def about(place, device):
    path = f"/sys/devices/tests/usb1/{place}".encode()
    head = struct.pack(">256s32sIII", path, place.encode(), 1, device.product + 1, SPEED)
    head += struct.pack(">HHH", VENDOR, device.product, 0x100)
    return head + bytes([*device.kind, 1, 1, device.configuration()[4]])


def exactly(connection, size):
    data = bytearray()
    while len(data) < size:
        part = connection.recv(min(size - len(data), 1 << 20))
        if not part:
            raise ConnectionError("closed")
        data += part
    return bytes(data)


def serve(connection):
    connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    with connection:
        try:
            _, code, _ = struct.unpack(">HHI", exactly(connection, 8))
            if code == 0x8005:
                out = struct.pack(">HHII", 0x111, 5, 0, len(DEVICES))
                for place, device in DEVICES.items():
                    out += about(place, device)
                    parts = device.configuration()
                    at = 0
                    while at < len(parts):
                        if parts[at + 1] == 4 and parts[at + 3] == 0:
                            out += parts[at + 5 : at + 8] + b"\0"
                        at += parts[at]
                connection.sendall(out)
            elif code == 0x8003:
                place = exactly(connection, 32).rstrip(b"\0").decode()
                device = DEVICES.get(place)
                connection.sendall(struct.pack(">HHI", 0x111, 3, device is None))
                if device:
                    connection.sendall(about(place, device))
                    print("attached", place, flush=True)
                    run(connection, device)
        except (ConnectionError, OSError) as error:
            print("ended:", error, flush=True)


def run(connection, device):
    device.reset()
    streams = {}

    def answer(number, status, data=b"", size=None, parts=b"", count=0, wrong=0):
        size = len(data) if size is None else size
        head = struct.pack(">IIIIIiIIII8x", 3, number, 0, 0, 0, status, size, 0, count, wrong)
        connection.sendall(head + data + parts)

    def send(number, status, data):
        if number in streams:
            sizes = streams.pop(number)
            out, parts, offset = b"", b"", 0
            for size in sizes:
                part, data = data[:size], data[size:]
                out += part
                parts += struct.pack(">IIIi", offset, size, len(part), 0)
                offset += size
            answer(number, status, out, None, parts, len(sizes))
        else:
            answer(number, status, data)

    device.send = send
    while True:
        head = exactly(connection, 48)
        command, number, _, is_in, address = struct.unpack(">IIIII", head[:20])
        if command == 2:
            (which,) = struct.unpack(">I", head[20:24])
            found = 0
            for pipe in device.pipes.values():
                for one in list(pipe.waiting):
                    if one[0] == which:
                        pipe.waiting.remove(one)
                        streams.pop(which, None)
                        found = UNLINKED
            connection.sendall(struct.pack(">IIIIIi24x", 4, number, 0, 0, 0, found))
            continue
        _, size, _, count, _ = struct.unpack(">IIIII", head[20:40])
        setup = head[40:]
        data = b"" if is_in else exactly(connection, size)
        count = 0 if count == 0xFFFFFFFF else count
        sizes = []
        if count:
            parts = exactly(connection, count * 16)
            sizes = [struct.unpack_from(">IIIi", parts, i * 16)[1] for i in range(count)]
        if address == 0:
            out = device.control(setup, data)
            if out is None:
                answer(number, STALL)
            else:
                answer(number, 0, out if is_in else b"", len(out) if is_in else size)
        elif is_in:
            if count:
                streams[number] = sizes
            device.take(address | 0x80, number, size)
        else:
            parts, offset = b"", 0
            for one in sizes:
                parts += struct.pack(">IIIi", offset, one, one, 0)
                offset += one
            answer(number, 0, b"", size, parts, count)
            device.give(address, data)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 3240
    server = socket.create_server(("127.0.0.1", port))
    print("ready", flush=True)
    while True:
        connection, _ = server.accept()
        threading.Thread(target=serve, args=(connection,), daemon=True).start()


if __name__ == "__main__":
    main()
