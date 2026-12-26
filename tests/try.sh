cat > x18.c <<'END'
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
#include <pthread.h>
#include <time.h>
__attribute__((noinline)) static long look(int yields) {
    long lost = 0;
    struct timespec a, b; clock_gettime(CLOCK_MONOTONIC, &a);
    do {
        unsigned long got;
        if (yields) {
            __asm__ volatile("mov x18, #0x1234\n mov x16, #331\n svc #0x80\n mov %0, x18" : "=r"(got) :: "x0", "x1", "x16", "x17", "x18", "cc", "memory");
        } else {
            __asm__ volatile("mov x18, #0x1234\n mov x9, #0x40000\n 1: subs x9, x9, #1\n b.ne 1b\n mov %0, x18" : "=r"(got) :: "x9", "x18", "cc");
        }
        if (got != 0x1234) lost++;
        clock_gettime(CLOCK_MONOTONIC, &b);
    } while (b.tv_sec - a.tv_sec < 2);
    return lost;
}
static void *run(void *name) { printf("%s: busy %ld, calls %ld\n", (char *)name, look(0), look(1)); fflush(stdout); return 0; }
int main() {
    run("first"); pthread_t t; pthread_create(&t, 0, run, "thread"); pthread_join(t, 0);
    if (!fork()) { run("child"); if (!fork()) { run("grandchild"); pthread_create(&t, 0, run, "its thread"); pthread_join(t, 0); _exit(0); } wait(0); _exit(0); }
    wait(0);
}
END
clang -O1 -o x18 x18.c -Wl,-platform_version,macos,11.0,12.0 2>&1 | grep -v warning; ./x18
s=target/release/silobox
otool -l $s | grep -A4 -E "LC_BUILD_VERSION|LC_VERSION_MIN"
$s pull alpine; $s run alpine true
SILOBOX_TRACE=1 $s run alpine uname 2>&1 | tail -60 | cut -c1-900
