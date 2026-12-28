# Sockets in a program of 32 bits, whose library asks for them all with `socketcall`. With the perl that
# Debian always has.
use Socket;
$| = 1;
socket(S, PF_INET, SOCK_STREAM, 0) or print "bad socket: $!\n";
socket(L, PF_INET, SOCK_STREAM, 0) and bind(L, sockaddr_in(7000, INADDR_LOOPBACK)) and listen(L, 5) or print "bad server: $!\n";
connect(S, sockaddr_in(7000, INADDR_LOOPBACK)) or print "bad connect: $!\n";
accept(C, L); syswrite(C, "hello"); sysread(S, $x, 5); print "talks $x\n";
socketpair(A, B, AF_UNIX, SOCK_STREAM, 0) or print "bad pair: $!\n";
syswrite(A, "pair"); sysread(B, $x, 4); print "$x\n";
socket(T, 16, 3, 0) and print "netlink\n";
# Those with a bad past.
socket(T, 38, 5, 0) and print "bad: ciphers\n";
socketpair(T, U, 38, 5, 0) and print "bad: a pair of ciphers\n";
socket(T, 40, 1, 0) and print "bad: machines\n";
# Only root has the right to it.
print socket(T, PF_INET, SOCK_RAW, 1) ? "raw\n" : "not raw\n";
# Many at once, from many.
for (1 .. 8) {
    fork or do { for (1 .. 300) { socket(T, PF_INET, SOCK_DGRAM, 0) or print "bad: $!\n" } exit };
}
1 while wait > 0;
print "many\n";