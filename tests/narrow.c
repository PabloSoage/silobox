// What the system calls of a program of 32 bits tell, for it to be the same in silobox as in Linux.
// gcc -m32 -O2 -static -pthread narrow.c
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/sem.h>
#include <sys/sendfile.h>
#include <sys/shm.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/times.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define SHOW(...) (printf(__VA_ARGS__), putchar('\n'), fflush(stdout))

static __thread int own = 5;
static volatile int count;
static char file[] = "/tmp/narrowXXXXXX";

static void files(void) {
    int f = mkstemp64(file);
    SHOW("write %zd", write(f, "0123456789", 10));
    struct stat s;
    int r = fstat(f, &s);
    SHOW("stat %d %lld %o %ju %ld", r, (long long)s.st_size, s.st_mode, (uintmax_t)s.st_nlink, (long)s.st_blksize);
    struct stat64 l;
    r = stat64(file, &l);
    SHOW("stat64 %d %lld same %d", r, (long long)l.st_size, l.st_ino == s.st_ino);
    SHOW("times %d", labs((long)(time(0) - s.st_mtime)) < 5);
    char b[32] = {0};
    SHOW("pread %zd %s", pread(f, b, 4, 3), b);
    SHOW("pwrite far %zd", pwrite64(f, "x", 1, 5LL << 30));
    SHOW("far %lld %lld", (long long)lseek64(f, 0, SEEK_END), (long long)lseek64(f, -2, SEEK_CUR));
    SHOW("cut %d %lld", ftruncate64(f, 8), (long long)lseek64(f, 0, SEEK_END));
    SHOW("fallocate %d", posix_fallocate64(f, 0, 20));
    struct iovec v[2] = {{b, 3}, {b + 10, 4}};
    memset(b, 0, sizeof b);
    SHOW("preadv %zd %s %s", preadv(f, v, 2, 1), b, b + 10);
    lseek(f, 0, SEEK_SET);
    SHOW("writev %zd", writev(f, v, 2));
    struct flock k = {F_WRLCK, SEEK_SET, 2, 5, 0};
    SHOW("lock %d", fcntl(f, F_SETLK, &k));
    if (!fork()) {
        struct flock k = {F_WRLCK, SEEK_SET, 0, 0, 0};
        int r = fcntl(f, F_GETLK, &k);
        SHOW("locked %d %d %ld %ld %d", r, k.l_type, (long)k.l_start, (long)k.l_len, k.l_pid == getppid());
        struct flock64 w = {F_WRLCK, SEEK_SET, 1LL << 33, 5, 0};
        SHOW("lock64 %d", fcntl(f, F_SETLK64, &w));
        _exit(0);
    }
    wait(0);
    struct timespec t[2] = {{1000, 5}, {2000, 7}};
    SHOW("utimens %d", futimens(f, t));
    fstat(f, &s);
    SHOW("then %ld %ld %ld %ld", (long)s.st_atim.tv_sec, s.st_atim.tv_nsec, (long)s.st_mtim.tv_sec, s.st_mtim.tv_nsec);
    struct timeval u[2] = {{3000, 5}, {4000, 7}};
    SHOW("utimes %d", utimes(file, u));
    stat(file, &s);
    SHOW("then %ld %ld", (long)s.st_mtim.tv_sec, s.st_mtim.tv_nsec);
    struct statfs d;
    struct statfs64 d6;
    r = statfs64("/tmp", &d6);
    SHOW("statfs %d %d %d", r, d6.f_bsize > 0, d6.f_blocks > 0);
    r = statfs("/proc", &d);
    SHOW("proc %d %lx", r, (long)d.f_type);
    char dir[64];
    sprintf(dir, "%s.d", file);
    mkdir(dir, 0700);
    for (int i = 0; i < 100; i++) {
        char n[99];
        sprintf(n, "%s/name%d", dir, i);
        close(open(n, O_CREAT | O_WRONLY, 0600));
    }
    int found = 0, sum = 0;
    DIR *o = opendir(dir);
    for (struct dirent *e; (e = readdir(o));)
        if (e->d_name[0] == 'n') found++, sum += atoi(e->d_name + 4), sum += e->d_type != DT_REG;
    closedir(o);
    SHOW("readdir %d %d", found, sum);
    // The oldest one, with the kind at the end.
    int h = open(dir, O_RDONLY);
    found = sum = 0;
    static char all[600];
    for (int n; (n = syscall(SYS_getdents, h, all, sizeof all)) > 0;)
        for (int at = 0; at < n; at += *(uint16_t *)(all + at + 8))
            if (all[at + 10] == 'n')
                found++, sum += atoi(all + at + 14), sum += all[at + *(uint16_t *)(all + at + 8) - 1] != DT_REG;
    SHOW("getdents %d %d", found, sum);
    close(h);
    for (int i = 0; i < 100; i++) {
        char n[99];
        sprintf(n, "%s/name%d", dir, i);
        unlink(n);
    }
    SHOW("rmdir %d", rmdir(dir));
    int g = open("/tmp", O_TMPFILE | O_RDWR, 0600);
    if (g >= 0) {
        off_t at = 1;
        SHOW("sendfile %zd %ld", sendfile(g, f, &at, 4), (long)at);
        close(g);
    }
    close(f);
}

static void *work(void *p) {
    own += (int)(intptr_t)p;
    for (int i = 0; i < 100000; i++) __sync_fetch_and_add(&count, 1);
    return (void *)(intptr_t)own;
}

static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t c = PTHREAD_COND_INITIALIZER;
static int turn;
static void *pass(void *p) {
    int mine = (int)(intptr_t)p;
    for (int i = 0; i < 2000; i++) {
        pthread_mutex_lock(&m);
        while (turn % 2 != mine) pthread_cond_wait(&c, &m);
        turn++;
        pthread_cond_signal(&c);
        pthread_mutex_unlock(&m);
    }
    return 0;
}

static void threads(void) {
    pthread_t t[8];
    int sum = 0;
    for (int i = 0; i < 8; i++) pthread_create(&t[i], 0, work, (void *)(intptr_t)i);
    for (int i = 0; i < 8; i++) {
        void *r;
        pthread_join(t[i], &r);
        sum += (int)(intptr_t)r;
    }
    SHOW("threads %d %d %d", count, sum, own);
    for (int i = 0; i < 2; i++) pthread_create(&t[i], 0, pass, (void *)(intptr_t)i);
    for (int i = 0; i < 2; i++) pthread_join(t[i], 0);
    SHOW("turns %d", turn);
    struct timespec w;
    clock_gettime(CLOCK_REALTIME, &w);
    w.tv_nsec += 30000000;
    if (w.tv_nsec >= 1000000000) w.tv_sec++, w.tv_nsec -= 1000000000;
    pthread_mutex_lock(&m);
    SHOW("wait %d", pthread_cond_timedwait(&c, &m, &w) == ETIMEDOUT);
    pthread_mutex_unlock(&m);
}

static volatile int seen, more;
static void simple(int s) { seen = s; }
static void full(int s, siginfo_t *i, void *u) {
    ucontext_t *c = u;
    seen = s;
    more = i->si_pid == getpid() && i->si_uid == getuid();
    if (i->si_code == SI_QUEUE) more = i->si_value.sival_int;
    if (!c->uc_mcontext.gregs[REG_EIP]) more = -1;
}
static sigjmp_buf back;
static void wrong(int s, siginfo_t *i, void *u) {
    ucontext_t *c = u;
    SHOW("wrong %d code %d at %p trap %d", s, i->si_code, i->si_addr, c->uc_mcontext.gregs[REG_TRAPNO]);
    siglongjmp(back, 1);
}
static void skip(int s, siginfo_t *i, void *u) {
    ucontext_t *c = u;
    c->uc_mcontext.gregs[REG_EIP] += 2;
    c->uc_mcontext.gregs[REG_EAX] = 77;
}
static void deep(int s) {
    char here;
    stack_t k;
    sigaltstack(0, &k);
    more = &here > (char *)k.ss_sp && &here < (char *)k.ss_sp + k.ss_size && k.ss_flags == SS_ONSTACK;
}
static void calculates(int s) {
    volatile double x = 3;
    for (int i = 0; i < 100; i++) x = x * 1.5 / 1.2;
}

static void signals(void) {
    struct sigaction a = {0}, o;
    signal(SIGUSR1, simple);
    raise(SIGUSR1);
    SHOW("signal %d", seen);
    a.sa_sigaction = full;
    a.sa_flags = SA_SIGINFO | SA_RESTART;
    sigaddset(&a.sa_mask, SIGUSR2);
    sigaction(SIGUSR1, &a, &o);
    SHOW("old %d", o.sa_handler == simple);
    sigaction(SIGUSR1, 0, &o);
    SHOW("now %d %d %d", o.sa_sigaction == full, sigismember(&o.sa_mask, SIGUSR2), sigismember(&o.sa_mask, SIGHUP));
    seen = 0;
    kill(getpid(), SIGUSR1);
    SHOW("info %d %d", seen, more);
    union sigval v = {.sival_int = 1234};
    sigqueue(getpid(), SIGUSR1, v);
    SHOW("value %d", more);
    // Of the oldest calls.
    unsigned int mask = 1 << (SIGUSR1 - 1), old = 0;
    syscall(SYS_sigprocmask, SIG_BLOCK, &mask, 0);
    seen = 0;
    raise(SIGUSR1);
    syscall(SYS_sigpending, &old);
    SHOW("pending %d %x", seen, old);
    syscall(SYS_sigprocmask, SIG_UNBLOCK, &mask, &old);
    SHOW("unblocked %d %x", seen, old);
    a.sa_sigaction = wrong;
    a.sa_flags = SA_SIGINFO | SA_NODEFER;
    int all[] = {SIGSEGV, SIGFPE, SIGILL, SIGBUS, SIGTRAP};
    for (int i = 0; i < 5; i++) sigaction(all[i], &a, 0);
    if (!sigsetjmp(back, 1)) *(volatile int *)0x10 = 1;
    if (!sigsetjmp(back, 1)) SHOW("%d", *(volatile int *)0x20);
    volatile int zero = 0;
    if (!sigsetjmp(back, 1)) {
        a.sa_sigaction = skip;
        sigaction(SIGILL, &a, 0);
        int r = 0;
        __asm__ volatile("ud2" : "+a"(r));
        SHOW("skipped %d", r);
    }
    (void)zero;
    static char other[32768];
    stack_t k = {.ss_sp = other, .ss_size = sizeof other};
    SHOW("altstack %d", sigaltstack(&k, 0));
    struct sigaction d = {.sa_handler = deep, .sa_flags = SA_ONSTACK};
    sigaction(SIGUSR2, &d, 0);
    more = 0;
    raise(SIGUSR2);
    SHOW("on it %d", more);
    // While it calculates, with both kinds of registers.
    struct sigaction e = {.sa_handler = calculates};
    sigaction(SIGALRM, &e, 0);
    struct itimerval every = {{0, 1000}, {0, 1000}}, was;
    setitimer(ITIMER_REAL, &every, 0);
    long double x = 1;
    double y = 1;
    for (int i = 0; i < 60000000; i++) x = x * 1.0000001L, y = y / 1.0000001;
    memset(&every, 0, sizeof every);
    setitimer(ITIMER_REAL, &every, &was);
    SHOW("numbers %.9Lf %.9f %ld", x, y, (long)was.it_interval.tv_usec);
    // One that waits is interrupted, or not.
    int p[2];
    pipe(p);
    e.sa_flags = SA_RESTART;
    sigaction(SIGALRM, &e, 0);
    if (!fork()) {
        usleep(60000);
        write(p[1], "k", 1);
        _exit(3);
    }
    every.it_value.tv_usec = 20000;
    setitimer(ITIMER_REAL, &every, 0);
    char b = 0;
    ssize_t n = read(p[0], &b, 1);
    SHOW("again %zd %c", n, b);
    int status;
    wait(&status);
    SHOW("status %d", WEXITSTATUS(status));
    setitimer(ITIMER_REAL, &every, 0);
    struct timespec w = {5, 0}, left;
    int r = nanosleep(&w, &left);
    SHOW("sleep %d %d %ld", r, errno, (long)left.tv_sec);
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, 0);
    v.sival_int = 99;
    sigqueue(getpid(), SIGUSR1, v);
    siginfo_t i;
    w.tv_sec = 1;
    r = sigtimedwait(&set, &i, &w);
    SHOW("sigtimedwait %d %d %d", r, i.si_value.sival_int, i.si_pid == getpid());
    w.tv_sec = 0;
    w.tv_nsec = 10000000;
    r = sigtimedwait(&set, &i, &w);
    SHOW("none %d %d", r, errno);
    int f = signalfd(-1, &set, 0);
    kill(getpid(), SIGUSR1);
    struct signalfd_siginfo y2;
    n = read(f, &y2, sizeof y2);
    SHOW("signalfd %zd %d", n, y2.ssi_signo);
    sigprocmask(SIG_UNBLOCK, &set, 0);
}

static void waits(void) {
    int p[2];
    pipe(p);
    fd_set s;
    FD_ZERO(&s);
    FD_SET(p[0], &s);
    struct timeval t = {0, 20000};
    int r = select(p[0] + 1, &s, 0, 0, &t);
    SHOW("select %d %d", r, FD_ISSET(p[0], &s) != 0);
    write(p[1], "a", 1);
    FD_SET(p[0], &s);
    struct timespec w = {1, 0};
    r = pselect(p[0] + 1, &s, 0, 0, &w, 0);
    SHOW("pselect %d %d", r, FD_ISSET(p[0], &s) != 0);
    struct pollfd f = {p[0], POLLIN, 0};
    SHOW("poll %d", poll(&f, 1, 100));
    sigset_t none;
    sigemptyset(&none);
    r = ppoll(&f, 1, &w, &none);
    SHOW("ppoll %d %x", r, f.revents);
    int e = epoll_create1(0);
    struct epoll_event v = {EPOLLIN, {.u64 = 0x1122334455667788}}, got = {0};
    epoll_ctl(e, EPOLL_CTL_ADD, p[0], &v);
    r = epoll_wait(e, &got, 1, 100);
    SHOW("epoll %d %llx", r, (long long)got.data.u64);
    int m = timerfd_create(CLOCK_MONOTONIC, 0);
    struct itimerspec i = {{0, 5000000}, {0, 5000000}}, o;
    timerfd_settime(m, 0, &i, 0);
    uint64_t n = 0;
    read(m, &n, 8);
    timerfd_gettime(m, &o);
    SHOW("timerfd %d %ld", n > 0, o.it_interval.tv_nsec);
    int g = eventfd(3, 0);
    read(g, &n, 8);
    SHOW("eventfd %d", (int)n);
    timer_t timer;
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1, .sigev_value.sival_int = 4321};
    more = 0;
    r = timer_create(CLOCK_MONOTONIC, &ev, &timer);
    struct sigaction a = {.sa_sigaction = full, .sa_flags = SA_SIGINFO};
    sigaction(SIGUSR1, &a, 0);
    memset(&i.it_interval, 0, sizeof i.it_interval);
    timer_settime(timer, 0, &i, 0);
    seen = 0;
    while (!seen) pause();
    SHOW("timer %d %d", r, seen);
    timer_delete(timer);
    struct timespec c1, c2;
    clock_gettime(CLOCK_MONOTONIC, &c1);
    w.tv_sec = 0;
    w.tv_nsec = 20000000;
    clock_nanosleep(CLOCK_MONOTONIC, 0, &w, 0);
    clock_gettime(CLOCK_MONOTONIC, &c2);
    long long d = (c2.tv_sec - c1.tv_sec) * 1000000000LL + c2.tv_nsec - c1.tv_nsec;
    SHOW("slept %d", d >= 20000000 && d < 200000000);
    struct timeval now;
    gettimeofday(&now, 0);
    SHOW("time %d %d", labs((long)(now.tv_sec - time(0))) < 2, clock_getres(CLOCK_MONOTONIC, &w));
}

static void sockets(void) {
    int s[2];
    SHOW("socketpair %d", socketpair(AF_UNIX, SOCK_DGRAM, 0, s));
    int f = open("/dev/null", O_RDONLY);
    char b[64] = "hola", x[CMSG_SPACE(8)] = {0};
    struct iovec v = {b, 5};
    struct msghdr h = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = x, .msg_controllen = sizeof x};
    struct cmsghdr *c = CMSG_FIRSTHDR(&h);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(8);
    int two[2] = {f, 1};
    memcpy(CMSG_DATA(c), two, 8);
    ssize_t n = sendmsg(s[0], &h, 0);
    SHOW("sendmsg %zd", n);
    memset(b, 0, sizeof b);
    memset(x, 0, sizeof x);
    v.iov_len = 64;
    n = recvmsg(s[1], &h, 0);
    c = CMSG_FIRSTHDR(&h);
    memcpy(two, CMSG_DATA(c), 8);
    struct stat o;
    SHOW("recvmsg %zd %s %u %u flags %x fds %d", n, b, h.msg_controllen, c->cmsg_len, h.msg_flags, fstat(two[0], &o) == 0 && S_ISCHR(o.st_mode));
    int one = 1;
    setsockopt(s[1], SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
    send(s[0], "u", 1, 0);
    char y[128];
    h.msg_control = y;
    h.msg_controllen = sizeof y;
    n = recvmsg(s[1], &h, 0);
    c = CMSG_FIRSTHDR(&h);
    struct ucred u;
    memcpy(&u, CMSG_DATA(c), sizeof u);
    SHOW("creds %zd %d %u", n, u.pid == getpid(), h.msg_controllen);
    struct timeval t = {0, 30000}, got;
    socklen_t z = sizeof got;
    SHOW("limit %d", setsockopt(s[1], SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t));
    int r = getsockopt(s[1], SOL_SOCKET, SO_RCVTIMEO, &got, &z);
    SHOW("limit %d %ld %ld %u", r, (long)got.tv_sec, (long)got.tv_usec / 10000, z);
    n = recv(s[1], b, 1, 0);
    SHOW("late %zd %d", n, errno);
    struct mmsghdr q[3] = {0};
    struct iovec w[3] = {{"a", 1}, {"bc", 2}, {"def", 3}};
    for (int i = 0; i < 3; i++) q[i].msg_hdr.msg_iov = &w[i], q[i].msg_hdr.msg_iovlen = 1;
    r = sendmmsg(s[0], q, 3, 0);
    SHOW("sendmmsg %d %u", r, q[2].msg_len);
    char in[3][8] = {0};
    for (int i = 0; i < 3; i++) w[i].iov_base = in[i], w[i].iov_len = 8, q[i].msg_len = 0;
    r = recvmmsg(s[1], q, 3, MSG_WAITFORONE, 0);
    SHOW("recvmmsg %d %s %s %s %u", r, in[0], in[1], in[2], q[2].msg_len);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(l, (void *)&a, sizeof a);
    z = sizeof a;
    getsockname(l, (void *)&a, &z);
    listen(l, 5);
    int k = socket(AF_INET, SOCK_STREAM, 0);
    SHOW("connect %d %u", connect(k, (void *)&a, sizeof a), z);
    int j = accept(l, 0, 0);
    write(k, "tcp", 3);
    memset(b, 0, sizeof b);
    n = read(j, b, 9);
    int ready;
    write(k, "tcp", 3);
    usleep(20000);
    ioctl(j, FIONREAD, &ready);
    SHOW("tcp %zd %s %d", n, b, ready);
}

static void shared(void) {
    int s = semget(IPC_PRIVATE, 3, 0600);
    union { int val; struct semid_ds *buf; unsigned short *array; } u = {.val = 5};
    semctl(s, 1, SETVAL, u);
    struct semid_ds d;
    u.buf = &d;
    int r = semctl(s, 0, IPC_STAT, u);
    SHOW("sem %d %lu %d %o", r, (long)d.sem_nsems, semctl(s, 1, GETVAL), d.sem_perm.mode);
    struct sembuf o = {1, -6, IPC_NOWAIT};
    r = semop(s, &o, 1);
    SHOW("semop %d %d", r, errno);
    struct timespec t = {0, 10000000};
    o.sem_flg = 0;
    r = semtimedop(s, &o, 1, &t);
    SHOW("semtimedop %d %d", r, errno);
    semctl(s, 0, IPC_RMID);
    int m = shmget(IPC_PRIVATE, 10000, 0600);
    char *p = shmat(m, 0, 0);
    strcpy(p, "shared");
    if (!fork()) {
        p[0] = 'S';
        _exit(0);
    }
    wait(0);
    struct shmid_ds e;
    r = shmctl(m, IPC_STAT, &e);
    SHOW("shm %s %d %zu %lu %d", p, r, e.shm_segsz, (long)e.shm_nattch, e.shm_cpid == getpid());
    shmdt(p);
    shmctl(m, IPC_RMID, 0);
    int q = msgget(IPC_PRIVATE, 0600);
    struct { long kind; char text[16]; } g = {7, "message"}, h = {0};
    r = msgsnd(q, &g, 8, 0);
    struct msqid_ds i;
    msgctl(q, IPC_STAT, &i);
    SHOW("msgsnd %d %lu %d", r, (long)i.msg_qnum, i.msg_lspid == getpid());
    ssize_t n = msgrcv(q, &h, 16, 7, 0);
    SHOW("msgrcv %zd %ld %s", n, h.kind, h.text);
    msgctl(q, IPC_RMID, 0);
}

static void process(void) {
    struct rlimit l;
    getrlimit(RLIMIT_CORE, &l);
    l.rlim_cur = 4096;
    SHOW("setrlimit %d", setrlimit(RLIMIT_CORE, &l));
    getrlimit(RLIMIT_CORE, &l);
    SHOW("getrlimit %lu", (long)l.rlim_cur);
    unsigned int two[2];
    syscall(SYS_ugetrlimit, RLIMIT_AS, two);
    SHOW("none %x", two[1]);
    struct rusage u;
    int got = getrusage(RUSAGE_SELF, &u);
    SHOW("rusage %d %d", got, u.ru_utime.tv_sec + u.ru_utime.tv_usec > 0);
    struct sysinfo i;
    got = sysinfo(&i);
    SHOW("sysinfo %d %d %d", got, i.uptime > 0, (long long)i.totalram * i.mem_unit > 100 << 20);
    struct tms t;
    got = times(&t);
    SHOW("times %d %d", got != -1, t.tms_utime > 0);
    cpu_set_t c;
    got = sched_getaffinity(0, sizeof c, &c);
    SHOW("affinity %d %d", got, CPU_COUNT(&c) > 0);
    SHOW("setaffinity %d", sched_setaffinity(0, sizeof c, &c));
    SHOW("ids %d %d %d", getuid() == geteuid(), (int)syscall(SYS_getuid) == (int)getuid(), getgroups(0, 0) >= 0);
    siginfo_t s = {0};
    int p = fork();
    if (!p) _exit(9);
    int r = waitid(P_PID, p, &s, WEXITED);
    SHOW("waitid %d %d %d %d", r, s.si_pid == p, s.si_status, s.si_code);
    p = fork();
    if (!p) raise(SIGKILL), _exit(0);
    int w;
    wait4(p, &w, 0, &u);
    SHOW("wait4 %d %d", WIFSIGNALED(w), WTERMSIG(w));
    char *e[] = {"A=1", "B=2", 0};
    char *a[] = {"/bin/sh", "-c", "echo $A$B $0 $1; exit 4", "x", "y", 0};
    if (!(p = vfork())) execve(a[0], a, e), _exit(1);
    waitpid(p, &w, 0);
    SHOW("execve %d", WEXITSTATUS(w));
    p = 0;
    // Shown when it has ended, for both not to write at the same time.
    r = posix_spawn(&p, a[0], 0, 0, a, e);
    waitpid(p, &w, 0);
    SHOW("spawn %d", r);
    SHOW("nice %d", nice(3));
}

static void memory(void) {
    char *p = mmap(0, 3 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    p[5] = 1;
    char *q = mremap(p, 3 << 20, 9 << 20, MREMAP_MAYMOVE);
    SHOW("mremap %d %d", q[5], q[8 << 20]);
    SHOW("madvise %d %d", madvise(q, 4096, MADV_DONTNEED), q[5]);
    SHOW("munmap %d", munmap(q, 9 << 20));
    int f = open(file, O_RDWR);
    ftruncate(f, 3 * 4096);
    pwrite(f, "second", 6, 8192);
    p = mmap(0, 4096, PROT_READ, MAP_SHARED, f, 8192);
    SHOW("mmap %s", p);
    unsigned int six[6] = {0, 4096, PROT_READ, MAP_PRIVATE, f, 8192};
    p = (char *)syscall(SYS_mmap, six);
    SHOW("old mmap %s", p);
    // Code that is made now, that uses the thread and calls the system.
    unsigned char code[] = {0x65, 0xa1, 0, 0, 0, 0, 0x50, 0xb8, 20, 0, 0, 0, 0xcd, 0x80, 0x5a, 0xc3};
    p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memcpy(p, code, sizeof code);
    mprotect(p, 4096, PROT_READ | PROT_EXEC);
    unsigned long long r = ((unsigned long long (*)(void))p)();
    SHOW("made %d %d", (int)r == getpid(), (unsigned)(r >> 32) == (unsigned)pthread_self());
    void *big = malloc(300 << 20);
    SHOW("big %d", big != 0);
    free(big);
    void *b = sbrk(0);
    SHOW("brk %d", sbrk(1 << 20) == b);
}

int main(void) {
    files();
    threads();
    signals();
    waits();
    sockets();
    shared();
    process();
    memory();
    unlink(file);
    return 0;
}
