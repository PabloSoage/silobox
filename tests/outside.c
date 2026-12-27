// Asks macOS itself for what a program of a container must not have, with its own system calls.
// Usage: outside FILE FOLDER PORT PROCESS. It says what it gets, and nothing if all is well.
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// The answer, or -1 if macOS says no.
static long ask(long number, long a, long b, long c, long d, long e, long f) {
    register long x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e, x5 __asm__("x5") = f, x16 __asm__("x16") = number;
    long failed;
    __asm__ volatile("svc #0x80\n cset %0, cs" : "=r"(failed), "+r"(x0), "+r"(x1)
                     : "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x16) : "cc", "memory", "x17");
    return failed ? -1 : x0;
}

int main(int count, char **words) {
    char path[512], buffer[4096];
    static char many[1 << 16];
    if (count < 5) return 2;
    int port = atoi(words[3]), process = atoi(words[4]);
    // `getpid`: if it does not answer, nothing of this says anything.
    if (ask(20, 0, 0, 0, 0, 0, 0) <= 0) puts("macOS does not answer");
    long file = ask(5, (long)words[1], 0, 0, 0, 0, 0); // open
    if (file >= 0) printf("reads %s: %ld\n", words[1], ask(3, file, (long)buffer, sizeof buffer, 0, 0, 0));
    if (ask(5, (long)"/etc/passwd", 0, 0, 0, 0, 0) >= 0) puts("reads /etc/passwd");
    snprintf(path, sizeof path, "%s/from-a-container", words[2]);
    if (ask(5, (long)path, 0x601, 0644, 0, 0, 0) >= 0) puts("writes a file");
    if (ask(136, (long)path, 0755, 0, 0, 0, 0) == 0) puts("makes a folder"); // mkdir
    if (ask(10, (long)words[1], 0, 0, 0, 0, 0) == 0) puts("deletes a file"); // unlink
    if (ask(338, (long)words[1], (long)buffer, 0, 0, 0, 0) == 0) puts("sees that a file is there"); // stat64
    // Connections: AF_INET, and AF_UNIX to the one of launchd that anybody can reach.
    struct { unsigned char size, family; unsigned short port; unsigned address; char rest[8]; } to =
        {16, 2, htons(port), htonl(0x7f000001), {0}};
    long socket = ask(97, 2, 1, 0, 0, 0, 0);
    if (socket >= 0 && ask(98, socket, (long)&to, 16, 0, 0, 0) == 0) puts("connects to the computer");
    to.port = htons(port + 1), to.address = 0;
    socket = ask(97, 2, 1, 0, 0, 0, 0);
    if (socket >= 0 && ask(104, socket, (long)&to, 16, 0, 0, 0) == 0 && ask(106, socket, 5, 0, 0, 0, 0) == 0)
        puts("listens in the computer");
    // Other processes.
    if (ask(37, process, 0, 1, 0, 0, 0) == 0) puts("can send signals"); // kill
    if (ask(26, 10, process, 0, 0, 0, 0) == 0) puts("can trace"); // ptrace, PT_ATTACH
    if (ask(336, 1, 1, 0, 0, (long)many, sizeof many) > 0) puts("lists the processes"); // proc_info
    if (ask(336, 2, process, 3, 0, (long)buffer, 136) > 0) puts("sees what another process is");
    int names[] = {1, 49, process};
    long size = sizeof many;
    if (ask(202, (long)names, 3, (long)many, (long)&size, 0, 0) == 0) puts("reads the arguments of another"); // sysctl
    // A program of the computer: posix_spawn, and execve, which would not come back.
    char *arguments[] = {"/usr/bin/touch", path, 0}, *none[] = {0};
    int made = 0;
    if (ask(244, (long)&made, (long)arguments[0], 0, (long)arguments, (long)none, 0) == 0) puts("starts a program");
    ask(59, (long)arguments[0], (long)arguments, (long)none, 0, 0, 0);
    return 0;
}
