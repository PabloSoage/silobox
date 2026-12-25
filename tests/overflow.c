// What happens to a program that overflows its stack and has another one for its handler.
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

static sigjmp_buf back;
static char other[65536];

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
    signal(SIGSEGV, SIG_DFL);
    fflush(stdout);
    if (fork() == 0) deeper(0);
    wait(&status);
    printf("without a handler, signal %d\n", WTERMSIG(status));
}