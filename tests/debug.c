/* What tests/debug.sh looks at with gdb and strace. */
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

volatile int total, count, stop_now;
static volatile int hits;

__attribute__((noinline)) int add(int a, int b) {
    total += a;
    return a * 3 + b;
}

static void on(int signal) { hits++; }

static void *work(void *place) {
    *(int *)place = 5;
    return 0;
}

int main(int count_of, char **words) {
    const char *what = count_of > 1 ? words[1] : "";
    if (!strcmp(what, "wait")) {
        while (!stop_now) {
            count++;
            usleep(1000);
        }
        puts("freed");
        return 0;
    }
    if (!strcmp(what, "bad")) return *(volatile int *)0;
    int x = 0;
    for (int i = 1; i <= 3; i++) x = add(i, x);
    printf("x %d total %d\n", x, total);
    fflush(stdout);
    signal(SIGUSR1, on);
    pthread_t threads[3];
    int parts[3];
    for (int i = 0; i < 3; i++) pthread_create(&threads[i], 0, work, &parts[i]);
    for (int i = 0; i < 3; i++) pthread_join(threads[i], 0);
    kill(getpid(), SIGUSR1);
    pid_t child = fork();
    if (!child) _exit(4);
    int status;
    waitpid(child, &status, 0);
    printf("hits %d child %d\n", hits, WEXITSTATUS(status));
    return 7;
}