// What programs ask of the kernel: threads, signals, processes, memory, files and sockets. It writes
// the same in a processor of 32 bits and in the translator.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define SAY(...) (printf(__VA_ARGS__), putchar('\n'))
static int wrong;
#define HAS(what) do { if (!(what)) printf("wrong in line %d: %s (errno %d)\n", __LINE__, #what, errno), wrong++; } while (0)

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static int together, turn;
static long long total;
static __thread int own = 5;
static int tries;

static void *add(void *many) {
    for (int i = 0; i < (int)(intptr_t)many; i++) {
        __atomic_add_fetch(&total, 0x100000001ll, __ATOMIC_SEQ_CST);
        pthread_mutex_lock(&lock);
        together++;
        pthread_mutex_unlock(&lock);
        own++;
    }
    return (void *)(intptr_t)own;
}

static void *ping(void *me) {
    for (int i = 0; i < 2000; i++) {
        pthread_mutex_lock(&lock);
        while (turn != (int)(intptr_t)me) pthread_cond_wait(&changed, &lock);
        turn = !turn;
        pthread_cond_broadcast(&changed);
        pthread_mutex_unlock(&lock);
    }
    return 0;
}

static volatile sig_atomic_t seen, seen_value;
static void count(int s) { seen += s == SIGUSR1; }
static void told(int s, siginfo_t *info, void *c) {
    (void)c;
    seen_value = info->si_value.sival_int + s;
}
static sigjmp_buf out;
static void *volatile where;
static volatile unsigned stopped_at;
static void fault(int s, siginfo_t *info, void *context) {
    ucontext_t *c = context;
    where = info->si_addr;
    stopped_at = c->uc_mcontext.arm_pc;
    if (s == SIGSEGV && where == (void *)16) siglongjmp(out, 1);
    // Goes on after it, with another number.
    c->uc_mcontext.arm_r0 = 77;
    c->uc_mcontext.arm_pc += 4;
}
__attribute__((naked, target("arm"), noinline)) static int read_at(const void *p) {
    __asm__("ldr r0, [r0]\nadd r0, r0, #1\nbx lr");
}

// All the registers have to be the same after a signal, wherever it comes.
__attribute__((noinline)) static unsigned work(unsigned n) {
    unsigned a = 1, b = 2, c = 3;
    double d = 1, e = 1.0000001;
    for (unsigned i = 0; i < n; i++) {
        a = a * 1103515245 + 12345 + (b >> 3);
        b ^= a << 7 | c >> 25;
        c += b * (a & 15);
        d = d * e + 1e-9 * (a & 7);
        if (d > 1e6) d = 1;
        if (a % 3 == 0) b++;
    }
    return a ^ b ^ c ^ (unsigned)(d * 1e3);
}

static int compare(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }

int main(int size, char **words) {
    if (size > 1) {
        SAY("child: %s %s, %s", words[1], words[2], getenv("OWN"));
        return 9;
    }
    setvbuf(stdout, 0, _IOLBF, 0);
    char name[] = "/tmp/silobox-arm-XXXXXX";

    // Numbers.
    SAY("%.17g %.9g %lld %llu %d", 1 / 3.0, sinf(1), 123456789012345678ll / 7, ~0ull % 1000000007, -7 / 2);
    SAY("%.15g %.15g %.15g %a", exp(1), pow(2, .5), atan2(1, -1), 1e-310);
    SAY("%lld %d %u", (long long)-1e18, (int)3e9f, (unsigned)-1.5);
    char text[200];
    snprintf(text, sizeof text, "%s-%05d-%x", "text", 42, 0xbeef);
    HAS(!strcmp(text, "text-00042-beef") && strlen(text) == 15 && strchr(text, '4') == text + 8);
    int all[1000];
    for (int i = 0; i < 1000; i++) all[i] = (i * 7919) % 1000;
    qsort(all, 1000, 4, compare);
    for (int i = 0; i < 1000; i++) HAS(all[i] == i);

    // Threads.
    pthread_t threads[8];
    void *back;
    for (int i = 0; i < 8; i++) HAS(!pthread_create(threads + i, 0, add, (void *)20000));
    for (int i = 0; i < 8; i++) HAS(!pthread_join(threads[i], &back) && back == (void *)20005);
    SAY("threads: %d %llx", together, total);
    for (int i = 0; i < 2; i++) pthread_create(threads + i, 0, ping, (void *)(intptr_t)i);
    for (int i = 0; i < 2; i++) pthread_join(threads[i], 0);
    for (int i = 0; i < 300; i++) {
        HAS(!pthread_create(threads, 0, add, (void *)1));
        pthread_join(threads[0], &back);
    }
    SAY("after 300 more: %d", together);

    // Signals.
    struct sigaction a = {.sa_handler = count};
    sigaction(SIGUSR1, &a, 0);
    for (int i = 0; i < 1000; i++) raise(SIGUSR1);
    a.sa_sigaction = told, a.sa_flags = SA_SIGINFO;
    sigaction(SIGRTMIN + 1, &a, 0);
    sigqueue(getpid(), SIGRTMIN + 1, (union sigval){.sival_int = 1000});
    SAY("signals: %d %d", seen, seen_value - SIGRTMIN);
    sigset_t set, old;
    sigemptyset(&set), sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, &old);
    raise(SIGUSR1);
    HAS(seen == 1000);
    sigpending(&old);
    HAS(sigismember(&old, SIGUSR1));
    sigprocmask(SIG_UNBLOCK, &set, 0);
    HAS(seen == 1001);
    a.sa_sigaction = fault;
    sigaction(SIGSEGV, &a, 0), sigaction(SIGBUS, &a, 0);
    if (!sigsetjmp(out, 1)) SAY("%d", *(volatile int *)16);
    HAS(where == (void *)16);
    char *page = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mprotect(page + 4096, 4096, PROT_NONE);
    int value = read_at(page + 4096);
    SAY("fault: %d %d %d", value, where == page + 4096, stopped_at == ((unsigned)read_at & ~1u));
    unsigned expected = work(3000000);
    a.sa_handler = count, a.sa_flags = SA_RESTART;
    sigaction(SIGALRM, &a, 0);
    struct itimerval often = {{0, 200}, {0, 200}};
    setitimer(ITIMER_REAL, &often, 0);
    for (int i = 0; i < 6; i++) HAS(work(3000000) == expected);
    memset(&often, 0, sizeof often), setitimer(ITIMER_REAL, &often, 0);
    a.sa_flags = 0, sigaction(SIGALRM, &a, 0);
    int ends[2];
    pipe(ends);
    ualarm(20000, 0);
    HAS(read(ends[0], text, 1) == -1 && errno == EINTR);
    a.sa_flags = SA_RESTART, sigaction(SIGALRM, &a, 0);
    ualarm(20000, 0);
    if (!fork()) {
        usleep(80000);
        write(ends[1], "x", 1);
        _exit(3);
    }
    HAS(read(ends[0], text, 1) == 1 && *text == 'x');
    int status;
    HAS(wait(&status) > 0 && WEXITSTATUS(status) == 3);
    stack_t other = {.ss_sp = malloc(32768), .ss_size = 32768};
    HAS(!sigaltstack(&other, 0));

    // Processes.
    setenv("OWN", "yes", 1);
    char *arguments[] = {"me", "one", "two words", 0};
    extern char **environ;
    pid_t child;
    HAS(!posix_spawn(&child, "/proc/self/exe", 0, 0, arguments, environ));
    waitpid(child, &status, 0);
    SAY("status %d", WEXITSTATUS(status));
    HAS(posix_spawn(&child, "/not/there", 0, 0, arguments, environ) == ENOENT);
    if (!(child = fork())) abort();
    struct rusage usage;
    HAS(wait4(child, &status, 0, &usage) == child && WTERMSIG(status) == SIGABRT && usage.ru_maxrss > 0);
    if (!(child = fork())) *(volatile int *)20 = 1, _exit(0);
    waitpid(child, &status, 0);
    if (!(child = vfork())) execl("/bin/sh", "sh", "-c", "exit 4", (char *)0), _exit(1);
    waitpid(child, &status, 0);
    SAY("shell %d", WEXITSTATUS(status));

    // Files.
    int file = mkstemp(name);
    HAS(file >= 0 && write(file, "0123456789", 10) == 10);
    struct iovec pieces[2] = {{text, 3}, {text + 100, 3}};
    HAS(preadv(file, pieces, 2, 2) == 6 && !memcmp(text, "234", 3) && !memcmp(text + 100, "567", 3));
    HAS(ftruncate64(file, 5000000000ll) == 0 && lseek64(file, 0, SEEK_END) == 5000000000ll);
    HAS(pwrite64(file, "end", 3, 4999999990ll) == 3 && pread64(file, text, 3, 4999999990ll) == 3 && !memcmp(text, "end", 3));
    struct stat64 s;
    HAS(!fstat64(file, &s) && s.st_size == 5000000000ll && S_ISREG(s.st_mode) && s.st_nlink == 1 && s.st_uid == getuid());
    HAS(llabs(s.st_mtime - (long long)time(0)) < 5);
    struct statfs64 disk;
    HAS(!statfs64("/", &disk) && disk.f_blocks > 0 && disk.f_namelen == 255);
    struct flock64 range = {.l_type = F_WRLCK, .l_start = 4500000000ll, .l_len = 10};
    HAS(!fcntl(file, F_SETLK64, &range));
    if (!fork()) {
        range.l_type = F_WRLCK;
        _exit(fcntl(file, F_GETLK64, &range) == 0 && range.l_pid == getppid() && range.l_start == 4500000000ll ? 6 : 1);
    }
    wait(&status);
    SAY("lock %d", WEXITSTATUS(status));
    char *map = mmap64(0, 4096, PROT_READ, MAP_SHARED, file, 4096);
    HAS(map != MAP_FAILED && map[0] == 0);
    map = mremap(map, 4096, 65536, MREMAP_MAYMOVE);
    HAS(map != MAP_FAILED && map[65535] == 0 && !munmap(map, 65536));
    unlink(name);
    HAS(access(name, F_OK) == -1 && errno == ENOENT);

    // Code that the program writes: it has to be told, and then it changes.
    unsigned *code = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    long made = 0;
    for (int i = 0; i < 200; i++) {
        code[0] = 0xe3a00000 | i, code[1] = 0xe12fff1e;
        __builtin___clear_cache((char *)code, (char *)(code + 2));
        for (int j = 0; j < 10; j++) made += ((int (*)(void))code)();
    }
    SAY("made %ld", made);

    // Sockets, and a file through one.
    int pair[2];
    HAS(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    char besides[CMSG_SPACE(4)];
    struct msghdr message = {.msg_iov = pieces, .msg_iovlen = 1, .msg_control = besides, .msg_controllen = sizeof besides};
    struct cmsghdr *c = CMSG_FIRSTHDR(&message);
    c->cmsg_level = SOL_SOCKET, c->cmsg_type = SCM_RIGHTS, c->cmsg_len = CMSG_LEN(4);
    memcpy(CMSG_DATA(c), &ends[1], 4);
    HAS(sendmsg(pair[0], &message, 0) == 3);
    memset(besides, 0, sizeof besides), message.msg_controllen = sizeof besides;
    HAS(recvmsg(pair[1], &message, 0) == 3 && message.msg_controllen == CMSG_LEN(4) && c->cmsg_type == SCM_RIGHTS);
    int another;
    memcpy(&another, CMSG_DATA(c), 4);
    HAS(write(another, "y", 1) == 1 && read(ends[0], text, 1) == 1 && *text == 'y');
    struct timeval limit = {0, 30000};
    HAS(!setsockopt(pair[0], SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit));
    HAS(recv(pair[0], text, 1, 0) == -1 && errno == EAGAIN);

    // Waiting.
    struct pollfd wait_for = {pair[1], POLLIN, 0};
    HAS(poll(&wait_for, 1, 10) == 0);
    write(pair[0], "z", 1);
    HAS(poll(&wait_for, 1, 1000) == 1 && wait_for.revents == POLLIN);
    fd_set some;
    FD_ZERO(&some);
    FD_SET(pair[1], &some);
    limit.tv_sec = 1;
    HAS(select(pair[1] + 1, &some, 0, 0, &limit) == 1 && FD_ISSET(pair[1], &some));
    int epoll = epoll_create1(0), timer = timerfd_create(CLOCK_MONOTONIC, 0);
    struct itimerspec soon = {.it_value = {0, 10000000}};
    HAS(!timerfd_settime(timer, 0, &soon, 0));
    struct epoll_event event = {.events = EPOLLIN, .data.u64 = 0x1122334455667788ull}, got[4];
    HAS(!epoll_ctl(epoll, EPOLL_CTL_ADD, timer, &event));
    HAS(epoll_wait(epoll, got, 4, 1000) == 1 && got[0].data.u64 == event.data.u64);
    struct timespec before, after, nap = {0, 20000000};
    clock_gettime(CLOCK_MONOTONIC, &before);
    nanosleep(&nap, 0);
    clock_gettime(CLOCK_MONOTONIC, &after);
    long far = (after.tv_sec - before.tv_sec) * 1000 + (after.tv_nsec - before.tv_nsec) / 1000000;
    HAS(far >= 19 && far < 2000);
    struct rlimit most;
    HAS(!getrlimit(RLIMIT_NOFILE, &most) && most.rlim_cur >= 256);
    void *large = malloc(200 << 20);
    HAS(large);
    memset(large, 1, 1 << 20), free(large);
    (void)tries;
    SAY("%d wrong", wrong);
    return wrong != 0;
}
