// Calls that the libraries still do not use, or only if they are there: clone3, futex_waitv and cachestat.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct ask { uint64_t flags, handle, child, parent, signal, stack, room, pointer, numbers, count, group; };
struct word { uint64_t value, address; uint32_t flags, none; };
static uint32_t own[3];

static long make(struct ask *ask, size_t size) { return syscall(435, ask, size); }
static const char *error(long result) { return result < 0 ? strerror(errno) : "no error"; }
static long wait_any(uint32_t *words, int count, int flags, int milliseconds) {
    struct word all[3] = {{0}};
    for (int i = 0; i < count; i++) all[i] = (struct word){0, (uintptr_t)&words[i], flags, 0};
    struct timespec until;
    clock_gettime(CLOCK_MONOTONIC, &until);
    until.tv_nsec += milliseconds * 1000000L;
    until.tv_sec += until.tv_nsec / 1000000000, until.tv_nsec %= 1000000000;
    return syscall(449, all, count, 0, &until, CLOCK_MONOTONIC);
}
static void *wake_own(void *which) {
    usleep(50000);
    uint32_t *word = &own[(long)which];
    __atomic_store_n(word, 1, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, word, 129, 1, 0, 0, 0);
    return 0;
}

// Locks that Linux itself gives, with the priority of who waits.
static pthread_mutex_t given;
static int in, most, turns, handled;
static void count(int signal) { (void)signal, handled++; }
static void *take_turns(void *none) {
    for (int i = 0; i < 2000; i++) {
        pthread_mutex_lock(&given);
        if (++in > most) most = in;
        if (i % 50 == 0) usleep(1);
        turns++, in--;
        pthread_mutex_unlock(&given);
    }
    return none;
}
static void given_locks(void) {
    pthread_mutexattr_t how;
    pthread_mutexattr_init(&how);
    printf("given locks: %s\n", strerror(pthread_mutexattr_setprotocol(&how, PTHREAD_PRIO_INHERIT)));
    pthread_mutex_init(&given, &how);
    pthread_t all[4];
    for (int i = 0; i < 4; i++) pthread_create(&all[i], 0, take_turns, 0);
    for (int i = 0; i < 4; i++) pthread_join(all[i], 0);
    printf("%d turns, %d at once\n", turns, most);
    // The calls, one by one: 6 takes it, 7 leaves it and 8 only tries.
    static uint32_t word;
    uint32_t own = syscall(SYS_gettid);
    long first = syscall(SYS_futex, &word, 6 | 128, 0, 0, 0, 0);
    int good = word == own;
    const char *again = error(syscall(SYS_futex, &word, 6 | 128, 0, 0, 0, 0));
    printf("%ld %d, again: %s, ", first, good, again);
    first = syscall(SYS_futex, &word, 7 | 128, 0, 0, 0, 0);
    printf("left: %ld %u, ", first, word);
    printf("not its own: %s, ", error(syscall(SYS_futex, &word, 7 | 128, 0, 0, 0, 0)));
    word = 0x3ffffff;
    printf("of nobody: %s\n", error(syscall(SYS_futex, &word, 6 | 128, 0, 0, 0, 0)));
    // Shared with another process that has it for a while, and a signal that does not end the wait.
    uint32_t *shared = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (fork() == 0) {
        syscall(SYS_futex, shared, 6, 0, 0, 0, 0);
        shared[1] = 1;
        usleep(100000);
        kill(getppid(), SIGUSR1);
        usleep(100000);
        shared[1] = 2;
        _exit(syscall(SYS_futex, shared, 7, 0, 0, 0, 0) != 0);
    }
    struct sigaction action = {.sa_handler = count};
    sigaction(SIGUSR1, &action, 0);
    while (__atomic_load_n(&shared[1], __ATOMIC_SEQ_CST) == 0) usleep(1000);
    printf("only tried: %s, ", error(syscall(SYS_futex, shared, 8, 0, 0, 0, 0)));
    struct timespec soon;
    clock_gettime(CLOCK_REALTIME, &soon);
    soon.tv_nsec += 20000000;
    soon.tv_sec += soon.tv_nsec / 1000000000, soon.tv_nsec %= 1000000000;
    printf("for a while: %s, ", error(syscall(SYS_futex, shared, 6, 0, &soon, 0, 0)));
    first = syscall(SYS_futex, shared, 6, 0, 0, 0, 0);
    int status;
    printf("at last: %ld %d %d, ", first, (shared[0] & 0x3fffffff) == own, handled);
    printf("said %u, ", shared[1]);
    wait(&status);
    printf("other %d\n", status);
}

// Not `pthread_exit`, that leaves them itself in some libraries.
static void *end_with(void *lock) {
    pthread_mutex_lock(lock);
    usleep(300000);
    syscall(SYS_exit, 0);
    return 0;
}

int main(void) {
    // A child, with its descriptor, its number in both, and no handlers.
    signal(SIGUSR1, (void (*)(int))abort);
    signal(SIGUSR2, SIG_IGN);
    int handle = -1, parent = 0;
    static int child;
    struct ask ask = {.flags = 0x1000 | 0x100000 | 0x1000000 | 0x100000000, .handle = (uintptr_t)&handle,
                      .parent = (uintptr_t)&parent, .child = (uintptr_t)&child, .signal = SIGCHLD};
    long made = make(&ask, sizeof ask);
    if (made == 0) {
        struct sigaction one, two;
        sigaction(SIGUSR1, 0, &one), sigaction(SIGUSR2, 0, &two);
        _exit(child == getpid() && one.sa_handler == SIG_DFL && two.sa_handler == SIG_IGN ? 7 : 8);
    }
    siginfo_t how = {0};
    int waited = waitid(P_PIDFD, handle, &how, WEXITED);
    printf("child %d %d %d\n", made > 0 && made == parent, waited, how.si_status);
    // In the memory of this one, with a stack.
    void *stack = mmap(0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    printf("stack %d\n", stack != MAP_FAILED);
    ask = (struct ask){.signal = SIGCHLD, .stack = (uintptr_t)stack};
    printf("no size: %s\n", error(make(&ask, sizeof ask)));
    ask = (struct ask){.flags = SIGCHLD};
    printf("signal in the flags: %s\n", error(make(&ask, sizeof ask)));
    printf("small: %s\n", error(make(&ask, 56)));
    uint64_t big[16] = {0};
    big[4] = SIGCHLD, big[15] = 1;
    printf("unknown: %s\n", error(make((struct ask *)big, sizeof big)));
    // Several words of this process.
    pthread_t thread;
    pthread_create(&thread, 0, wake_own, (void *)2);
    printf("own %ld\n", wait_any(own, 3, 2 | 128, 5000));
    pthread_join(thread, 0);
    printf("changed: %s\n", error(wait_any(own, 3, 2 | 128, 5000)));
    own[2] = 0;
    printf("late: %s\n", error(wait_any(own, 3, 2 | 128, 20)));
    printf("flags: %s\n", error(wait_any(own, 3, 1, 20)));
    // And shared with another.
    uint32_t *shared = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (fork() == 0) {
        usleep(50000);
        shared[1] = 1;
        _exit(syscall(SYS_futex, &shared[1], 1, 1, 0, 0, 0) != 1);
    }
    long one = wait_any(shared, 3, 2, 5000);
    int status;
    wait(&status);
    printf("shared %ld %d\n", one, status);
    // Locks that a thread or a process has when it ends: who waits has to know.
    static pthread_mutex_t *lock;
    lock = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    pthread_mutexattr_t how_locks;
    pthread_mutexattr_init(&how_locks);
    pthread_mutexattr_setrobust(&how_locks, PTHREAD_MUTEX_ROBUST);
    pthread_mutexattr_setpshared(&how_locks, PTHREAD_PROCESS_SHARED);
    pthread_mutex_init(lock, &how_locks);
    for (int kind = 0; kind < 3; kind++) {
        int other = -1;
        if (kind == 0)
            pthread_create(&thread, 0, end_with, lock);
        else if ((other = fork()) == 0) {
            pthread_mutex_lock(lock);
            usleep(300000);
            _exit(0);
        }
        usleep(100000);
        if (kind == 2 && fork() == 0) {
            usleep(50000);
            _exit(kill(other, SIGKILL) != 0);
        }
        int got = pthread_mutex_lock(lock);
        printf("lock of one that ended: %s\n", got == EOWNERDEAD ? "told" : strerror(got));
        pthread_mutex_consistent(lock);
        pthread_mutex_unlock(lock);
        while (kind && wait(0) > 0) {}
    }
    given_locks();
    // How much of a file is in memory.
    FILE *file = tmpfile();
    for (int i = 0; i < 5000; i++) fputs("text", file);
    fflush(file);
    uint64_t range[2] = {0, 0}, pages[5] = {0};
    long result = syscall(451, fileno(file), range, pages, 0);
    printf("pages %ld %llu\n", result, (unsigned long long)pages[0]);
    // Who can use a pipe with a name is changed by what is open too.
    struct stat facts;
    struct timespec times[2] = {{1000, 0}, {2000, 0}};
    mkfifo("/named", 0600);
    int named = open("/named", O_RDWR);
    result = fchmod(named, 0400) | fchown(named, 5, 6) | futimens(named, times);
    stat("/named", &facts);
    printf("pipe with a name %ld %o %d %d %ld\n", result, facts.st_mode, facts.st_uid, facts.st_gid, (long)facts.st_mtime);
}
