// What programs get instead of what Darling has.

// Darling says that the stack of the first thread starts in the middle of a page, and Linux makes it larger as
// it is used. Virtual machines close pages at its end, as in macOS all of it is there from the beginning.
void *pthread_get_stackaddr_np(void *);
unsigned long pthread_get_stacksize_np(void *);
void *pthread_self(void);
struct limit { unsigned long now, most; };
int getrlimit(int what, struct limit *limit);

static void *whole(void *thread) { return (void *)((unsigned long)pthread_get_stackaddr_np(thread) & ~4095UL); }

__attribute__((constructor)) static void grow(void)
{
    void *me = pthread_self();
    struct limit stack;
    // With less than this, that end is where Linux gives nothing. The 3 is for the stack.
    if (getrlimit(3, &stack) || stack.now < pthread_get_stacksize_np(me) + (4 << 20)) return;
    *(volatile char *)((char *)whole(me) - pthread_get_stacksize_np(me));
}

// Those that look for names share one socket in Darling whatever the thread, and each closes it at the end: with
// two at once the second closes a number that is of another connection by then. So they take turns.
struct mutex { long kind; char rest[56]; };
int pthread_mutex_lock(struct mutex *), pthread_mutex_unlock(struct mutex *);
static struct mutex turn = {0x32AAABA7, {0}};
int getaddrinfo(const char *, const char *, const void *, void **);
int getnameinfo(const void *, unsigned, char *, unsigned, char *, unsigned, int);
void *gethostbyname(const char *);
void *gethostbyname2(const char *, int);
void *gethostbyaddr(const void *, unsigned, int);
#define TURN(kind, call) { pthread_mutex_lock(&turn); kind got = call; pthread_mutex_unlock(&turn); return got; }

static int addresses(const char *name, const char *service, const void *like, void **found)
    TURN(int, getaddrinfo(name, service, like, found))
static int names(const void *at, unsigned size, char *name, unsigned most, char *service, unsigned room, int how)
    TURN(int, getnameinfo(at, size, name, most, service, room, how))
static void *host(const char *name) TURN(void *, gethostbyname(name))
static void *host_of(const char *name, int family) TURN(void *, gethostbyname2(name, family))
static void *host_at(const void *at, unsigned size, int family) TURN(void *, gethostbyaddr(at, size, family))

// Waiting for something of another thread. In Darling a server is asked for it, each time, and now and then
// nobody wakes who waits. Here it is Linux who is asked, and only if somebody waits. The two numbers are in
// the part of the structure that nobody uses.
struct condition { long kind, own[4]; unsigned turn, waiting; };
struct time { long seconds, rest; };
int pthread_cond_init(struct condition *, const void *);
int pthread_cond_wait(struct condition *, struct mutex *);
int pthread_cond_timedwait(struct condition *, struct mutex *, const struct time *);
int pthread_cond_timedwait_relative_np(struct condition *, struct mutex *, const struct time *);
int pthread_cond_signal(struct condition *), pthread_cond_broadcast(struct condition *);
int pthread_cond_signal_thread_np(struct condition *, void *);
void pthread_testcancel(void);
enum { WAIT = 0, WAKE = 1, WAIT_UNTIL = 9 | 256, TOO_LATE = 110, TOO_LATE_HERE = 60, WRONG = 22 };

static long futex(unsigned *at, long what, long value, const struct time *time)
{
    long answer;
    register const struct time *fourth __asm__("r10") = time;
    register long fifth __asm__("r8") = 0, sixth __asm__("r9") = 0xffffffff;
    __asm__ volatile("syscall" : "=a"(answer)
        : "a"(202L), "D"(at), "S"(what), "d"(value), "r"(fourth), "r"(fifth), "r"(sixth) : "rcx", "r11", "memory");
    return answer;
}

static int start(struct condition *c, const void *how)
{
    int bad = pthread_cond_init(c, how);
    c->turn = c->waiting = 0;
    return bad;
}

static int wait_for(struct condition *c, struct mutex *mutex, long what, const struct time *time)
{
    if (time && (time->rest < 0 || time->rest >= 1000000000)) return WRONG;
    pthread_testcancel();
    // Who changes the number later than this wakes it, or does not let it sleep.
    __atomic_add_fetch(&c->waiting, 1, __ATOMIC_SEQ_CST);
    unsigned turn = __atomic_load_n(&c->turn, __ATOMIC_SEQ_CST);
    int bad = pthread_mutex_unlock(mutex);
    long how = bad ? 0 : time && time->seconds < 0 ? -TOO_LATE : futex(&c->turn, what, turn, time);
    __atomic_sub_fetch(&c->waiting, 1, __ATOMIC_SEQ_CST);
    if (bad) return bad;
    bad = pthread_mutex_lock(mutex);
    pthread_testcancel();
    return bad ? bad : how == -TOO_LATE ? TOO_LATE_HERE : 0;
}

static int wait(struct condition *c, struct mutex *mutex) { return wait_for(c, mutex, WAIT, 0); }
static int wait_until(struct condition *c, struct mutex *mutex, const struct time *time)
{
    return wait_for(c, mutex, WAIT_UNTIL, time);
}
static int wait_some(struct condition *c, struct mutex *mutex, const struct time *time)
{
    return wait_for(c, mutex, WAIT, time);
}

static int wake(struct condition *c, int how_many)
{
    __atomic_add_fetch(&c->turn, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&c->waiting, __ATOMIC_SEQ_CST)) futex(&c->turn, WAKE, how_many, 0);
    return 0;
}
static int wake_one(struct condition *c) { return wake(c, 1); }
static int wake_all(struct condition *c) { return wake(c, 0x7fffffff); }
static int wake_thread(struct condition *c, void *thread) { return wake_all(c); }

__attribute__((used, section("__DATA,__interpose"))) static const void *const instead[][2] = {
    {whole, pthread_get_stackaddr_np}, {addresses, getaddrinfo}, {names, getnameinfo},
    {host, gethostbyname}, {host_of, gethostbyname2}, {host_at, gethostbyaddr},
    {start, pthread_cond_init}, {wait, pthread_cond_wait}, {wait_until, pthread_cond_timedwait},
    {wait_some, pthread_cond_timedwait_relative_np}, {wake_one, pthread_cond_signal},
    {wake_all, pthread_cond_broadcast}, {wake_thread, pthread_cond_signal_thread_np},
};
