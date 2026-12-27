// Signals come while a program jumps for the first time to pages of code.
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

enum { PAGES = 32, SIZE = 65536, TURNS = 600 };
static atomic_int done, seen;

static void handler(int signal) { (void)signal; atomic_fetch_add(&seen, 1); }

static void *bother(void *number) {
    unsigned pause = 1;
    while (!atomic_load(&done)) {
        syscall(SYS_tgkill, getpid(), *(int *)number, SIGURG);
        // Without a rest, slower processors never get to finish what a page needs.
        pause = pause * 1103515245 + 12345;
        for (volatile unsigned i = pause >> 16 & 0x7fff; i > 0; i--) {}
    }
    return NULL;
}

int main(void) {
    int number = (int)syscall(SYS_gettid), ran = 0;
    pthread_t other;
    signal(SIGURG, handler);
    pthread_create(&other, NULL, bother, &number);
    for (int turn = 0; turn < TURNS; turn++) {
        unsigned char *code = mmap(NULL, PAGES * SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        for (int i = 0; i < PAGES; i++) {
#ifdef __aarch64__
            *(unsigned *)(code + i * SIZE) = 0xd65f03c0; // ret
#else
            code[i * SIZE] = 0xc3;
#endif
        }
        __builtin___clear_cache((char *)code, (char *)code + PAGES * SIZE);
        mprotect(code, PAGES * SIZE, PROT_READ | PROT_EXEC);
        for (int i = 0; i < PAGES; i++) {
            ((void (*)(void))(code + i * SIZE))();
            ran++;
        }
        munmap(code, PAGES * SIZE);
    }
    atomic_store(&done, 1);
    pthread_join(other, NULL);
    printf("%d pages, %s signals\n", ran, atomic_load(&seen) > 100 ? "many" : "few");
    return 0;
}
