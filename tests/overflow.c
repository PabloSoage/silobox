// What happens to a program that overflows its stack and has another one for its handler.
#define _GNU_SOURCE
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static __thread sigjmp_buf back;
static __thread char other[65536];

static void handler(int number, siginfo_t *info, void *context) {
    siglongjmp(back, 1);
}

static __attribute__((noinline)) int deeper(int n) {
    volatile char some[200];
    some[n % 200] = 1;
    return deeper(n + 1) + some[(n + 1) % 200];
}

static int recover(void) {
    volatile int times = 0;
    if (sigsetjmp(back, 1)) times++;
    if (times < 3) deeper(0);
    return times;
}

static void *thread(void *unused) {
    stack_t stack = {.ss_sp = other, .ss_size = sizeof other};
    sigaltstack(&stack, 0);
    return (void *)(long)recover();
}

// With a stack as the ones that the C library of GNU makes.
static void in_threads(void) {
    enum { SIZE = 1 << 20, GUARD = 4096, COUNT = 4 };
    pthread_t all[COUNT];
    char *stacks[COUNT];
    long times = 0;
    for (int i = 0; i < COUNT; i++) {
        pthread_attr_t how;
        stacks[i] = mmap(0, SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
        mprotect(stacks[i] + GUARD, SIZE - GUARD, PROT_READ | PROT_WRITE);
        pthread_attr_init(&how);
        pthread_attr_setstack(&how, stacks[i] + GUARD, SIZE - GUARD);
        pthread_create(&all[i], &how, thread, 0);
    }
    for (int i = 0; i < COUNT; i++) {
        void *one;
        pthread_join(all[i], &one);
        times += (long)one;
        munmap(stacks[i], SIZE);
    }
    printf("the threads, %ld\n", times);
}

int main(void) {
    stack_t stack = {.ss_sp = other, .ss_size = sizeof other};
    struct sigaction action = {.sa_sigaction = handler, .sa_flags = SA_ONSTACK | SA_SIGINFO};
    sigaltstack(&stack, 0);
    sigaction(SIGSEGV, &action, 0);
    printf("recovered %d times\n", recover());
    fflush(stdout);
    if (fork() == 0) exit(recover());
    int status;
    wait(&status);
    printf("the child, %d\n", WEXITSTATUS(status));
    in_threads();
    signal(SIGSEGV, SIG_DFL);
    fflush(stdout);
    if (fork() == 0) deeper(0);
    wait(&status);
    printf("without a handler, signal %d\n", WTERMSIG(status));
}