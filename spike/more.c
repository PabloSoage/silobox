// What the design of the engine for macOS depends on, besides facts.c.
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ucontext.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SHARED 0x300000000000UL
#define GUEST 0x100000000000UL

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

static void low(uint64_t at) {
    void *p = mmap((void *)at, 0x10000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
    printf("map at %llx: %s\n", at, p == (void *)at ? "yes" : strerror(errno));
}

static kern_return_t view(uint64_t to, uint64_t from, size_t size, int copy) {
    mach_vm_address_t at = to;
    vm_prot_t cur, max;
    kern_return_t r = mach_vm_remap(mach_task_self(), &at, size, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
                                    mach_task_self(), from, copy, &cur, &max, copy ? VM_INHERIT_COPY : VM_INHERIT_SHARE);
    printf("  remap copy=%d: %d, cur %x max %x\n", copy, r, cur, max);
    return r;
}

static void *idle(void *x) {
    (void)x;
    for (;;) pause();
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    printf("a function is at %p\n", (void *)main);
    low(0x10000);
    low(0x400000);
    low(0x80000000);
    low(0x100000000);

    size_t huge = 256UL << 30;
    double t = now();
    char *all = mmap((void *)SHARED, huge, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON | MAP_FIXED, -1, 0);
    printf("shared 256 GB: %s, %.0f us\n", all == (char *)SHARED ? "yes" : strerror(errno), now() - t);
    t = now();
    void *zone = mmap((void *)GUEST, 1UL << 40, PROT_NONE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE | MAP_FIXED, -1, 0);
    printf("1 TB of nothing: %s, %.0f us\n", zone == (void *)GUEST ? "yes" : strerror(errno), now() - t);
    munmap(zone, 1UL << 40);

    // Code in shared pages, seen from another place.
    uint32_t code[] = {0x52800540, 0xd65f03c0}; // mov w0, #42; ret
    memcpy(all + 0x100000, code, sizeof code);
    for (int copy = 0; copy < 2; copy++) {
        printf("a view of shared pages\n");
        uint64_t to = GUEST + copy * 0x100000;
        if (view(to, SHARED + 0x100000, 0x8000, copy)) continue;
        int ok = mprotect((void *)to, 0x8000, PROT_READ | PROT_EXEC);
        printf("  to run it: %s\n", ok ? strerror(errno) : "yes");
        if (!ok) {
            __builtin___clear_cache((char *)to, (char *)to + 64);
            pid_t p = fork();
            if (!p) _exit(((int (*)(void))to)() == 42 ? 0 : 1);
            int s;
            waitpid(p, &s, 0);
            printf("  it runs: status %x\n", s);
        }
        ok = mprotect((void *)to, 0x8000, PROT_READ | PROT_WRITE);
        printf("  to write it: %s\n", ok ? strerror(errno) : "yes");
        if (!ok) {
            ((char *)to)[100] = 7;
            printf("  the change is seen by the others: %d\n", all[0x100000 + 100] == 7);
            all[0x100000 + 100] = 0;
        }
    }

    // A shared view has to be shared with a child too, and a private one not.
    view(GUEST + 0x200000, SHARED + 0x200000, 0x4000, 0);
    view(GUEST + 0x300000, SHARED + 0x200000, 0x4000, 1);
    pid_t p = fork();
    if (!p) {
        *(int *)(GUEST + 0x200000) = 5;
        *(int *)(GUEST + 0x300000) = 6;
        _exit(0);
    }
    waitpid(p, 0, 0);
    printf("after a child: shared %d (5), its source %d (5), private %d (0 or 5)\n", *(int *)(GUEST + 0x200000),
           *(int *)(SHARED + 0x200000), *(int *)(GUEST + 0x300000));

    // How long a fork takes with that in memory, and with a thread.
    for (int round = 0; round < 3; round++) {
        if (round == 1) {
            memset(all + (1 << 30), 1, 256 << 20);
        }
        if (round == 2) {
            pthread_t thread;
            for (int i = 0; i < 4; i++) pthread_create(&thread, 0, idle, 0);
        }
        t = now();
        for (int i = 0; i < 50; i++) {
            p = fork();
            if (!p) _exit(0);
            waitpid(p, 0, 0);
        }
        printf("fork, exit and wait, round %d: %.0f us\n", round, (now() - t) / 50);
    }

    // Views one after another.
    t = now();
    for (int i = 0; i < 1000; i++) {
        mach_vm_address_t at = GUEST + 0x1000000 + i * 0x4000UL;
        vm_prot_t cur, max;
        mach_vm_remap(mach_task_self(), &at, 0x4000, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(),
                      SHARED + i * 0x4000UL, 1, &cur, &max, VM_INHERIT_DEFAULT);
    }
    printf("a view: %.1f us\n", (now() - t) / 1000);
    t = now();
    for (int i = 0; i < 1000; i++)
        mmap((void *)(GUEST + 0x2000000), 0x10000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
    printf("mmap: %.1f us\n", (now() - t) / 1000);
    return 0;
}
