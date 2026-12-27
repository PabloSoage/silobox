// What a program finds of itself: where its first stack ends, also in a child, and clocks that agree
// with those of the kernel. With musl, which looks for the end of the stack page by page.
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void stack(const char *who) {
    pthread_attr_t about;
    void *start;
    size_t size;
    pthread_getattr_np(pthread_self(), &about);
    pthread_attr_getstack(&about, &start, &size);
    char *here = (char *)&about;
    printf("%s %d %d\n", who, size <= 8 << 20, here > (char *)start && here < (char *)start + size);
    fflush(stdout);
}

static int64_t kernel(int clock) {
    struct timespec t;
    syscall(SYS_clock_gettime, clock, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

int main(void) {
    stack("stack");
    if (fork() == 0) {
        stack("child");
        _exit(0);
    }
    wait(0);
    int clocks[] = {CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_BOOTTIME, CLOCK_PROCESS_CPUTIME_ID, CLOCK_THREAD_CPUTIME_ID};
    for (int i = 0; i < 5; i++) {
        int bad = 0;
        for (int j = 0; j < 20000; j++) {
            struct timespec t;
            int64_t before = kernel(clocks[i]);
            bad += clock_gettime(clocks[i], &t) != 0;
            int64_t now = t.tv_sec * 1000000000LL + t.tv_nsec;
            // Someone may set the first one in the middle.
            bad += now < before || kernel(clocks[i]) < now;
        }
        printf("clock %d: %d\n", clocks[i], bad > 2);
    }
}
