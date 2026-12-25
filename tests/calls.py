"""Small things that programs expect of Linux. `calls.txt` is what a real Linux says."""

import ctypes
import errno
import fcntl
import os
import resource
import select
import signal
import socket
import struct
import tempfile
import termios
import threading
import time

LIBC = ctypes.CDLL(None, use_errno=True)


def tell(name, f):
    try:
        print(name, f(), flush=True)
    except OSError as error:
        print(name, errno.errorcode[error.errno], flush=True)


def pause(threads):
    hits = []
    signal.signal(signal.SIGALRM, lambda *_: hits.append(1))
    for _ in range(threads):
        threading.Thread(target=time.sleep, args=(1,), daemon=True).start()
    signal.setitimer(signal.ITIMER_REAL, 0.2)
    start = time.monotonic()
    signal.pause()
    return hits, 0.15 < time.monotonic() - start < 0.9


def counted():
    hits = []
    signal.signal(signal.SIGVTALRM, lambda *_: hits.append(1))
    signal.setitimer(signal.ITIMER_VIRTUAL, 0.05)
    end = time.monotonic() + 5
    while not hits and time.monotonic() < end:
        pass
    return hits


def fifo():
    os.mkfifo("f")
    f = os.open("f", os.O_RDWR)
    return os.fstat(f).st_ino == os.stat("f").st_ino


def two_pipes():
    return len({os.fstat(f).st_ino for f in os.pipe() + os.pipe()})


def part_of_a_pipe():
    r, w = os.pipe()
    os.set_blocking(w, False)
    all_of_it = os.write(w, bytes(100000))
    os.read(r, 8192)
    return all_of_it, os.write(w, bytes(100000))


def size_of_a_pipe():
    r, _ = os.pipe()
    return fcntl.fcntl(r, 1032), fcntl.fcntl(r, 1031, 5000), fcntl.fcntl(r, 1032)


def splice():
    r, w = os.pipe()
    os.write(w, b"by a pipe")
    with open("s", "w+b") as f:
        return os.splice(r, f.fileno(), 100), f.read()


def times(at):
    open("t", "w").close()
    os.utime("t", ns=(1_000_000_001, 2_000_000_002))
    s = os.stat("t")
    return s.st_atime_ns, s.st_mtime_ns


def files():
    old = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (20, old[1]))
    some = []
    try:
        while True:
            some.append(os.open("/", os.O_RDONLY))
    finally:
        last = some[-1]
        for f in some:
            os.close(f)
        resource.setrlimit(resource.RLIMIT_NOFILE, old)
        print("last", last)


def strange_name():
    name = b"n\xff\xfe"
    open(name, "w").close()
    return name in os.listdir(b".")


def flush():
    master, slave = os.openpty()
    os.write(slave, b"abcdef")
    out = [os.read(master, 2)]
    termios.tcflush(master, termios.TCOFLUSH)
    out.append(os.read(master, 2))
    termios.tcflush(master, termios.TCIFLUSH)
    os.write(slave, b"AB")
    return out + [os.read(master, 9)]


class Part(ctypes.Structure):
    _fields_ = [("at", ctypes.c_void_p), ("size", ctypes.c_size_t)]


def copy(f, process, to, at, size):
    f.restype = ctypes.c_ssize_t
    here, there = Part(ctypes.addressof(to), size), Part(at, size)
    out = f(process, ctypes.byref(here), 1, ctypes.byref(there), 1, 0)
    return out if out >= 0 else errno.errorcode[ctypes.get_errno()]


def memory_of_another():
    of_both = ctypes.create_string_buffer(b"parent", 50)
    at = ctypes.addressof(of_both)
    (r, w), (r2, w2) = os.pipe(), os.pipe()
    child = os.fork()
    if child == 0:
        of_both.value = b"child"
        os.write(w, b"x")
        os.read(r2, 1)
        os._exit(of_both.value == b"new")
    os.read(r, 1)
    seen = ctypes.create_string_buffer(50)
    out = [copy(LIBC.process_vm_readv, child, seen, at, 50), seen.value]
    seen.value = b"new"
    out.append(copy(LIBC.process_vm_writev, child, seen, at, 50))
    out += [copy(LIBC.process_vm_readv, child, seen, there, 10) for there in (16, 0x600000000000)]
    os.write(w2, b"x")
    return out, os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), of_both.value


def same_name():
    """A name of a socket is not that of another one that came later."""
    out = []
    for i in range(5):
        with socket.socket(socket.AF_UNIX) as s, socket.socket(socket.AF_UNIX) as c:
            s.bind(f"s{i}")
            s.listen()
            held = os.dup(s.fileno())
            c.connect(f"s{i}")
            os.unlink(f"s{i}")
            s.settimeout(2)
            s.accept()[0].close()
        out.append(held > 0)
    return out


def nobody(connected):
    with socket.socket(type=socket.SOCK_DGRAM) as s, socket.socket(type=socket.SOCK_DGRAM) as t:
        t.bind(("127.0.0.1", 0))
        to = t.getsockname()
        t.close()
        if not connected:
            return s.sendto(b"x", to), s.sendto(b"x", to)
        s.connect(to)
        print("first", s.send(b"x"))
        time.sleep(0.05)
        return s.send(b"x")


def pair():
    with socket.create_server(("127.0.0.1", 0)) as s:
        c = socket.create_connection(s.getsockname())
        return c, s.accept()[0]


def linger():
    c, s = pair()
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.close()
    time.sleep(0.05)
    return s.recv(1)


def closed():
    c, s = pair()
    c.close()
    time.sleep(0.05)
    print("first", s.send(b""), s.send(b"x"))
    time.sleep(0.05)
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    return s.send(b"x")


def not_yet():
    with socket.create_server(("127.0.0.1", 0)) as s, socket.socket() as c:
        c.setblocking(False)
        first = errno.errorcode[c.connect_ex(s.getsockname())]
        return first, select.select([], [c], [], 2)[1] == [c], c.getsockopt(1, socket.SO_ERROR)


def told():
    with socket.socket(type=socket.SOCK_DGRAM) as s, socket.socket(type=socket.SOCK_DGRAM) as c:
        s.bind(("127.0.0.1", 0))
        for option in (8, 12, 13):
            s.setsockopt(0, option, 1)
        c.sendmsg([b"x"], [(0, 2, struct.pack("i", 9)), (0, 1, struct.pack("i", 8))], 0, s.getsockname())
        return sorted((a, b, d[:4] + d[8:]) for a, b, d in s.recvmsg(9, 200)[1])


def both_ends():
    os.mkfifo("both")
    f = os.open("both", os.O_RDWR | os.O_NONBLOCK)
    out = [os.write(f, b"abc"), os.read(f, 9), select.select([f], [f], [], 0) == ([], [f], [])]
    try:
        os.read(f, 1)
    except BlockingIOError:
        out.append("empty")
    os.close(f)
    return out


def libc_call(name, *a):
    answer = getattr(LIBC, name)(*a)
    return answer if answer >= 0 else errno.errorcode[ctypes.get_errno()]


def tee():
    (a, b), (c, d) = os.pipe(), os.pipe()
    os.write(b, b"hello")
    count = libc_call("syscall", 276, a, d, 4, 0)
    return count, os.read(c, 9), os.read(a, 9)


def from_memory():
    a, b = os.pipe()
    text = ctypes.create_string_buffer(b"hello")
    part = (ctypes.c_uint64 * 2)(ctypes.addressof(text), 5)
    count = libc_call("syscall", 278, b, part, ctypes.c_ulong(1), 0)
    return count, os.read(a, 9)


def option(kind, *a):
    with socket.socket(type=kind) as s:
        s.setsockopt(*a)


def packet_in_parts():
    with socket.socket(type=socket.SOCK_DGRAM) as s, socket.socket(type=socket.SOCK_DGRAM) as c:
        s.bind(("127.0.0.1", 0))
        c.connect(s.getsockname())
        sent = c.send(b"one ", socket.MSG_MORE), c.send(b"two ", socket.MSG_MORE), c.send(b"three"), c.send(b"four")
        return sent, s.recv(99), s.recv(99)


def queue_tells():
    came = []
    signal.signal(signal.SIGUSR1, lambda *_: came.append(1))
    attributes = (ctypes.c_long * 8)(0, 4, 16)
    q = libc_call("syscall", 240, b"tells", os.O_CREAT | os.O_RDWR, 0o600, attributes)
    event = struct.pack("Pii48x", 7, signal.SIGUSR1, 0)
    out = [libc_call("syscall", 244, q, event), libc_call("syscall", 244, q, event)]
    out += [libc_call("syscall", 242, q, b"x", ctypes.c_ulong(1), 0, None) for _ in range(2)]
    time.sleep(0.05)
    libc_call("syscall", 241, b"tells")
    os.close(q)
    return out, came


def rights_of_queues():
    """What another user can do with a queue, a set of counters and shared memory of root."""
    ids = [libc_call("msgget", 0, 0o1600), libc_call("semget", 0, 1, 0o1600), libc_call("shmget", 0, 4096, 0o1600)]
    r, w = os.pipe()
    if os.fork() == 0:
        os.setuid(1000)
        operation = struct.pack("Hhh", 0, 1, 0)
        out = [
            libc_call("msgsnd", ids[0], ctypes.create_string_buffer(b"\1" + bytes(15)), ctypes.c_size_t(1), 0),
            libc_call("msgctl", ids[0], 0, None),
            libc_call("semop", ids[1], operation, ctypes.c_size_t(1)),
            libc_call("shmctl", ids[2], 0, None),
        ]
        os.write(w, repr(out).encode())
        os._exit(0)
    os.wait()
    ends = libc_call("msgctl", ids[0], 0, None), libc_call("semctl", ids[1], 0, 0), libc_call("shmctl", ids[2], 0, None)
    return os.read(r, 999).decode(), ends, libc_call("msgctl", ids[0], 0, None)


def no_room_for_handler():
    """The other stack cannot be written: SIGSEGV comes instead."""
    if os.fork() == 0:
        libc = ctypes.CDLL(None)
        libc.mmap.restype = ctypes.c_void_p
        at = libc.mmap(None, ctypes.c_size_t(65536), 0, 0x22, -1, ctypes.c_long(0))
        libc.sigaltstack(struct.pack("Pi4xP", at, 0, 65536), None)
        kind = ctypes.CFUNCTYPE(None, ctypes.c_int)
        ends = kind(lambda number: os._exit(number))
        handler = ctypes.cast(ends, ctypes.c_void_p).value
        libc.sigaction(signal.SIGSEGV, struct.pack("P128xi4xP", handler, 0, 0), None)
        libc.sigaction(signal.SIGUSR1, struct.pack("P128xi4xP", handler, 0x08000000, 0), None)
        os.kill(os.getpid(), signal.SIGUSR1)
        os._exit(0)
    return os.waitstatus_to_exitcode(os.wait()[1])


def tests():
    tell("pause", lambda: pause(0))
    tell("pause with others", lambda: pause(3))
    tell("time of the processor", counted)
    tell("fifo", fifo)
    tell("pipes", two_pipes)
    tell("part of a pipe", part_of_a_pipe)
    tell("size of a pipe", size_of_a_pipe)
    tell("splice", splice)
    tell("times", lambda: times("t"))
    tell("files", files)
    tell("a strange name", strange_name)
    tell("a name", lambda: open("x" * 255, "w").close())
    tell("a long name", lambda: open("x" * 256, "w"))
    tell("a long path", lambda: os.stat("/" + "a/" * 2048))
    tell("a new directory with open", lambda: open("new/", "w"))
    tell("flush", flush)
    tell("memory", memory_of_another)
    tell("names of sockets", same_name)
    tell("nobody", lambda: nobody(False))
    tell("nobody, connected", lambda: nobody(True))
    tell("linger", linger)
    tell("closed", closed)
    tell("not yet", not_yet)
    tell("told", told)
    tell("both ends", both_ends)
    tell("tee", tee)
    tell("from memory", from_memory)
    tell("encrypted by the system", lambda: option(socket.SOCK_STREAM, 6, 31, b"nothing"))
    tell("wrong level", lambda: option(socket.SOCK_STREAM, 500, 1, 1))
    tell("wrong size", lambda: option(socket.SOCK_STREAM, 1, 2, b"x"))
    tell("a packet in parts", packet_in_parts)
    tell("a queue that tells", queue_tells)
    tell("rights of queues", rights_of_queues)
    tell("no room for a handler", no_room_for_handler)
    tell("another container inside", lambda: libc_call("unshare", 0x10000000 | 0x100) in (0, "EPERM"))
    tell("sctp", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM, 250))


with tempfile.TemporaryDirectory() as folder:
    os.chdir(folder)
    tests()
    os.chdir("/")
