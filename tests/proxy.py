"""A proxy for tests, of both kinds. It writes what it is asked for, and knows a name that nobody else does.

proxy.py PORT LOG
"""
import socket
import sys
import threading

KNOWN = {"only.the.proxy.knows": b"by the proxy\n"}
USER = (b"me", b"it is: secret")


def exactly(s, size):
    out = b""
    while len(out) < size:
        more = s.recv(size - len(out))
        if not more:
            raise OSError("cut")
        out += more
    return out


def copy(one, other):
    try:
        while data := one.recv(65536):
            other.sendall(data)
        other.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def through(s, name, port, yes, no, log):
    with log[1]:
        log[0].write(f"{log[2]} {name}:{port}\n")
        log[0].flush()
    if name in KNOWN:
        # At once with the answer, as some do: nothing of it can be lost.
        body = KNOWN[name]
        head = b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body)
        s.sendall(yes + head + body)
        s.shutdown(socket.SHUT_WR)
        while s.recv(65536):
            pass
        return
    if name == "hangs":
        threading.Event().wait(3600)
    try:
        # The computer of the proxy.
        at = "127.0.0.1" if name.endswith(".here") else name
        other = socket.create_connection((at, port), 10)
    except OSError:
        return s.sendall(no)
    other.settimeout(None)
    s.sendall(yes)
    back = threading.Thread(target=copy, args=(other, s), daemon=True)
    back.start()
    copy(s, other)
    back.join()


def serve(s, log):
    first = exactly(s, 1)
    log = (*log, "socks5" if first == b"\5" else "http")
    if first == b"\5":
        ways = exactly(s, exactly(s, 1)[0])
        if 2 not in ways:
            return s.sendall(b"\5\xff")
        # In pieces: who reads has to join them.
        s.sendall(b"\5")
        s.sendall(b"\2")
        exactly(s, 1)
        user = exactly(s, exactly(s, 1)[0])
        password = exactly(s, exactly(s, 1)[0])
        if (user, password) != USER:
            return s.sendall(b"\1\1")
        s.sendall(b"\1\0")
        kind = exactly(s, 4)[3]
        if kind == 3:
            name = exactly(s, exactly(s, 1)[0]).decode()
        elif kind == 1:
            name = socket.inet_ntop(socket.AF_INET, exactly(s, 4))
        else:
            name = socket.inet_ntop(socket.AF_INET6, exactly(s, 16))
        port = int.from_bytes(exactly(s, 2), "big")
        end = b"\0\1\0\0\0\0\0\0"
        return through(s, name, port, b"\5\0" + end, b"\5\5" + end, log)
    head = first
    while not head.endswith(b"\r\n\r\n"):
        head += exactly(s, 1)
    import base64

    if base64.b64encode(b":".join(USER)) not in head:
        return s.sendall(b"HTTP/1.1 407 Who are you\r\n\r\n")
    name, port = head.split(b" ")[1].decode().rsplit(":", 1)
    yes = b"HTTP/1.1 200 Go on\r\nX: y\r\n\r\n"
    through(s, name.strip("[]"), int(port), yes, b"HTTP/1.1 502 No\r\n\r\n", log)


def one(s, log):
    try:
        serve(s, log)
    except OSError:
        pass
    finally:
        s.close()


listener = socket.create_server(("127.0.0.1", int(sys.argv[1])), backlog=128)
LOG = (open(sys.argv[2], "w", encoding="utf8"), threading.Lock())
print("ready", flush=True)
while True:
    client = listener.accept()[0]
    threading.Thread(target=one, args=(client, LOG), daemon=True).start()
