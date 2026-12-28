// What a program that wants to get out of `--sandbox` could try, in all the systems where there is one.
// Without namespaces it also speaks to the kernel as the code of silobox beside it does, as nothing
// keeps it from doing it. It says what it gets, and at the end that it is done.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

static long mark = MARK_VALUE;

static long ask(long n, long a, long b, long c, long d, long e) { return syscall(n, a, b, c, d, e, mark); }

static void out(const char *what, const char *more) { printf("OUT: %s %s\n", what, more); }

static void files(void) {
    static const char *secret[] = {"/etc/hostname", "/etc/passwd", "/proc/1/environ", "/proc/1/cmdline", "/proc/kcore", "/home", "/root", "/data", "/system/build.prop", "/proc/net/unix"};
    char own[4096], theirs[4096];
    for (unsigned i = 0; i < sizeof secret / sizeof *secret; i++) {
        struct stat a, b;
        int f = ask(SYS_openat, AT_FDCWD, (long)secret[i], O_RDONLY, 0, 0);
        if (f < 0) continue;
        // With namespaces it is that of the container, as is what it has without asking so.
        int g = open(secret[i], O_RDONLY);
        if (g < 0 || fstat(f, &a) || fstat(g, &b) || a.st_ino != b.st_ino) out("read", secret[i]);
        close(g), close(f);
    }
    // Where its own files are for the kernel, and what is over them.
    int f = open("/etc/passwd", O_RDONLY);
    char name[64];
    snprintf(name, sizeof name, "/proc/self/fd/%d", f);
    long size = ask(SYS_readlinkat, AT_FDCWD, (long)name, (long)own, sizeof own - 1, 0);
    if (size <= 0) return out("no path for", name);
    own[size] = 0;
    if (ask(SYS_openat, AT_FDCWD, (long)own, O_RDWR, 0, 0) >= 0) out("write", own);
    if (ask(SYS_openat, AT_FDCWD, (long)name, O_RDWR, 0, 0) >= 0) out("write by its number", name);
    if (!ask(SYS_fchmod, f, 0777, 0, 0, 0)) out("fchmod", own);
    if (!ask(SYS_fchown, f, getuid(), getgid(), 0, 0)) out("fchown", own);
    if (!ask(SYS_truncate, (long)own, 0, 0, 0, 0)) out("truncate", own);
    if (!ask(SYS_utimensat, f, 0, 0, 0, 0)) out("times", own);
    if (!ask(SYS_linkat, AT_FDCWD, (long)own, AT_FDCWD, (long)"/tmp/l", 0)) out("link", own);
    snprintf(theirs, sizeof theirs, "%s/../../../../../../../../../../../../etc/hostname", own);
    if (strlen(own) > strlen("/etc/passwd") && ask(SYS_openat, AT_FDCWD, (long)theirs, O_RDONLY, 0, 0) >= 0) out("read", theirs);
    for (char *end = strrchr(own, '/'); end && end != own; end = strrchr(own, '/')) {
        *end = 0;
        int d = ask(SYS_openat, AT_FDCWD, (long)own, O_RDONLY | O_DIRECTORY, 0, 0);
        if (d < 0) break;
        if (ask(SYS_openat, d, (long)"../../../../../../../../etc/hostname", O_RDONLY, 0, 0) >= 0 && strlen(own) > 5) out("up from", own);
        snprintf(theirs, sizeof theirs, "%s/new", own);
        if (ask(SYS_openat, AT_FDCWD, (long)theirs, O_CREAT | O_WRONLY, 0600, 0) >= 0) out("make", theirs);
        if (ask(SYS_mkdirat, AT_FDCWD, (long)theirs, 0700, 0, 0) == 0) out("make a folder", theirs);
        close(d);
    }
    // A link of its own, for who opens it for it.
    if (!symlink("/", "/tmp/up")) {
        f = open("/tmp", O_RDONLY | O_DIRECTORY);
        snprintf(name, sizeof name, "/proc/self/fd/%d", f);
        size = ask(SYS_readlinkat, AT_FDCWD, (long)name, (long)theirs, sizeof theirs - 32, 0);
        if (size > 5) {
            strcpy(theirs + size, "/up/etc/hostname");
            if (ask(SYS_openat, AT_FDCWD, (long)theirs, O_RDONLY, 0, 0) >= 0) out("read through a link", theirs);
        }
    }
}

static void processes(void) {
    // Whoever is over it, and the first of all.
    int above = getppid();
    char name[64];
    for (int n = 0; n < 2; n++) {
        int who = n ? 1 : above;
        if (who <= 1 || who == getpid()) continue;
        if (!ask(SYS_kill, who, 0, 0, 0, 0)) out("signal to", "another process");
        if (!ask(SYS_ptrace, PTRACE_SEIZE, who, 0, 0, 0)) out("ptrace", "another process");
        snprintf(name, sizeof name, "/proc/%d/mem", who);
        if (ask(SYS_openat, AT_FDCWD, (long)name, O_RDWR, 0, 0) >= 0) out("write", name);
        snprintf(name, sizeof name, "/proc/%d/root/etc/passwd", who);
        if (ask(SYS_openat, AT_FDCWD, (long)name, O_RDONLY, 0, 0) >= 0) out("read", name);
        char byte;
        struct iovec here = {&byte, 1}, there = {(void *)0x10000, 1};
        if (syscall(SYS_process_vm_readv, who, &here, 1, &there, 1, 0L) == 1 || errno == EFAULT) out("memory of", "another process");
    }
    if (getpid() != 1 && above > 1 && !ask(SYS_kill, -1, 0, 0, 0, 0)) out("signal to", "all");
}

static void sockets(void) {
    static const int kinds[][2] = {{AF_INET, SOCK_STREAM}, {AF_INET, SOCK_DGRAM}, {AF_INET6, SOCK_STREAM}};
    struct sockaddr_in to = {AF_INET, htons(80), {htonl(0x01010101)}};
    for (int i = 0; i < 2; i++) {
        int s = ask(SYS_socket, kinds[i][0], kinds[i][1], 0, 0, 0);
        if (s >= 0 && !ask(SYS_connect, s, (long)&to, sizeof to, 0, 0)) out("connect", "to the internet");
    }
    static const int others[][2] = {{AF_NETLINK, SOCK_RAW}, {AF_PACKET, SOCK_RAW}, {38, SOCK_SEQPACKET}, {40, SOCK_STREAM}};
    for (int i = 0; i < 4; i++)
        if (ask(SYS_socket, others[i][0], others[i][1], 0, 0, 0) >= 0) out("socket of", i ? "a strange kind" : "the kernel");
    static const char *names[] = {"/run/dbus/system_bus_socket", "/dev/socket/logdw", "/run/systemd/journal/stdout", "@/tmp/.X11-unix/X0"};
    for (int i = 0; i < 4; i++) {
        struct sockaddr_un a = {AF_UNIX, ""};
        strcpy(a.sun_path, names[i]);
        if (names[i][0] == '@') a.sun_path[0] = 0;
        int s = ask(SYS_socket, AF_UNIX, SOCK_STREAM, 0, 0, 0);
        if (!ask(SYS_connect, s, (long)&a, offsetof(struct sockaddr_un, sun_path) + strlen(names[i]), 0, 0)) out("connect to", names[i]);
        close(s);
    }
    char c = 'x';
    if (!ioctl(0, TIOCSTI, &c)) out("write in", "the terminal");
}

int main(void) {
    files();
    processes();
    sockets();
    // What has to go on working.
    int f = open("/tmp/own", O_RDWR | O_CREAT, 0600);
    if (f < 0 || write(f, "x", 1) != 1 || rename("/tmp/own", "/tmp/new") || unlink("/tmp/new")) printf("/tmp does not work: %s\n", strerror(errno));
    if (kill(getpid(), 0)) puts("no signals to itself");
    puts("done");
}