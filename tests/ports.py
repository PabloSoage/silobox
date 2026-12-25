# Sockets that share a port. What it prints is the same as on Linux.
import socket as S, errno
def new(kind, *options):
    s = S.socket(S.AF_INET, kind)
    for o in options: s.setsockopt(S.SOL_SOCKET, o, 1)
    s.settimeout(1); return s
def ask(name, f):
    try: return f'{name} {f()}'
    except TimeoutError: return f'{name} nothing'
    except OSError as e: return f'{name} {errno.errorcode[e.errno]}'
def tell(name, f): print(ask(name, f))
A, P, U, T = S.SO_REUSEADDR, S.SO_REUSEPORT, S.SOCK_DGRAM, S.SOCK_STREAM
at = ('127.0.0.1', 5301)
one = new(U, A); one.bind(('', 5301))
tell('udp without', lambda: new(U).bind(('', 5301)))
tell('udp port only', lambda: new(U, P).bind(('', 5301)))
c1, c2 = new(U), new(U); c1.connect(at); c2.connect(at)
c1.send(b'a'); d, a = one.recvfrom(9); one.connect(a)
two = new(U, A); tell('udp both', lambda: two.bind(('', 5301)))
c1.send(b'b'); c2.send(b'c')
tell('connected gets', lambda: one.recv(9)); tell('connected again', lambda: one.recv(9))
tell('the other gets', lambda: two.recv(9)); tell('the other again', lambda: two.recv(9))
one.send(b'd'); tell('answer', lambda: c1.recvfrom(9))
one.close(); c1.send(b'e'); tell('after close', lambda: two.recv(9))
tell('peer of any', lambda: (lambda s: (s.connect(('0.0.0.0', 5301)), s.getpeername()))(new(U)))
x, y = new(T, A), new(T, A); x.bind(('', 5302)); tell('tcp both', lambda: y.bind(('', 5302)))
x.listen(); tell('tcp second listen', y.listen); tell('tcp third', lambda: new(T, A).bind(('', 5302)))
l = [new(T, P) for _ in range(2)]
for s in l: s.bind(('', 5303)); s.listen(64)
cs = [S.create_connection(('127.0.0.1', 5303)) for _ in range(40)]
got = []
for s in l:
    s.settimeout(0.2); n = 0
    try:
        while True: s.accept(); n += 1
    except TimeoutError: got.append(n)
print('tcp shared', sum(got), all(got)); tell('tcp without', lambda: new(T, A).bind(('', 5303)))
print('options', [bool(new(T, P).getsockopt(1, o)) for o in (A, P)])
six = S.socket(S.AF_INET6, T); six.setsockopt(41, 26, 1); four = new(T)
four.bind(('', 5304)); six.bind(('::', 5304)); four.listen(); six.listen()
c = S.create_connection(('127.0.0.1', 5304)); tell('each version', lambda: four.accept()[1] == c.getsockname())
import threading, time
for how in (S.SHUT_WR, S.SHUT_RD, S.SHUT_RDWR):
    s = new(T, A); s.bind(('', 5305)); s.listen(); s.settimeout(None); said = []
    w = threading.Thread(target=lambda: said.append(ask('accept', lambda: s.accept()[1][0])), daemon=True); w.start(); time.sleep(0.2)
    tell('shutdown', lambda: s.shutdown(how)); w.join(0.5); print('waits', w.is_alive())
    ends = not w.is_alive()
    if not ends: S.create_connection(('127.0.0.1', 5305)); w.join()
    print(*said)
    if ends: tell('again', lambda: (s.listen(), S.create_connection(('127.0.0.1', 5305)) and 'listens'))
    s.close()
