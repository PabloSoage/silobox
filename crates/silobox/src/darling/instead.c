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

// What the last names were, for some seconds, as macOS does. Many threads ask for the same one at the same time.
struct found { int flags, family, kind, protocol; unsigned size; char *whole; void *address; struct found *next; };
static struct name { long until; int flags, family, many, bad; char name[256], at[12][64]; } known[32];
long time(long *);
int strcmp(const char *, const char *);
unsigned long strlcpy(char *, const char *, unsigned long);
void freeaddrinfo(void *);

static int look_for(const char *name, const char *service, const struct found *like, struct found **found)
{
    enum { FOR_MANY = 0x600, NUMBERS = 4, SECONDS = 10, FOR_BAD = 2 };
    static unsigned next;
    struct found any = {0};
    if (like) any = *like;
    struct name *n = 0;
    if (!name || any.flags & ~FOR_MANY) return getaddrinfo(name, service, like, (void **)found);
    for (int i = 0; i < 32; i++) {
        struct name *one = &known[i];
        if (one->until > time(0) && one->flags == any.flags && one->family == any.family && !strcmp(one->name, name)) n = one;
    }
    if (!n) {
        int bad = getaddrinfo(name, service, like, (void **)found);
        n = &known[next++ % 32];
        n->until = 0;
        if (strlcpy(n->name, name, sizeof n->name) >= sizeof n->name) return bad;
        n->flags = any.flags, n->family = any.family, n->many = 0, n->bad = bad;
        if (bad) {
            // Those that were waiting for the same one do not wait again, one after another.
            n->until = time(0) + FOR_BAD;
            return bad;
        }
        for (struct found *f = *found; f; f = f->next) {
            if (n->many == 12) return 0;
            char *at = n->at[n->many];
            // By its number.
            if (getnameinfo(f->address, f->size, at, 64, 0, 0, 2)) return 0;
            int i = 0;
            while (strcmp(n->at[i], at)) i++;
            if (i == n->many) n->many++;
        }
        n->until = time(0) + SECONDS;
        return 0;
    }
    if (n->bad) return n->bad;
    struct found **last = found;
    *last = 0;
    any.flags |= NUMBERS;
    for (int i = 0; i < n->many; i++) {
        int bad = getaddrinfo(n->at[i], service, &any, (void **)last);
        if (bad) {
            *last = 0;
            if (*found) freeaddrinfo(*found);
            return bad;
        }
        while (*last) last = &(*last)->next;
    }
    return 0;
}

static int addresses(const char *name, const char *service, const void *like, void **found)
    TURN(int, look_for(name, service, like, (struct found **)found))
static int names(const void *at, unsigned size, char *name, unsigned most, char *service, unsigned room, int how)
    TURN(int, getnameinfo(at, size, name, most, service, room, how))
static void *host(const char *name) TURN(void *, gethostbyname(name))
static void *host_of(const char *name, int family) TURN(void *, gethostbyname2(name, family))
static void *host_at(const void *at, unsigned size, int family) TURN(void *, gethostbyaddr(at, size, family))

// Waiting for something of another thread. In Darling a server is asked for it each time, and it takes ten times
// longer. Here it is Linux who is asked, and only if somebody waits. The two numbers are in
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

// Who makes an event of its own and sets it off at once, as programs of Rust do to wake a thread, only makes it
// in Darling, and nobody wakes. So it is made first, and then set off. It is one that stays there: if telling of
// it took it away, that could happen between both.
struct event { unsigned long id; short filter; unsigned short flags; unsigned how; long data; void *own; };
enum { READ = -1, OWN = -10, END = 0x8000, ADD = 1, ONCE = 0x10, STAYS = 0x20, RECEIPT = 0x40, SET_OFF = 0x1000000 };
int kevent(int, const struct event *, int, struct event *, int, const struct time *);
struct look { int file; short what, is; };
int poll(struct look *, unsigned, int);
long recv(int, void *, unsigned long, int);

// Whether nothing else will come. To look at what is next would take the error of those that are broken.
static int is_ended(int file)
{
    enum { SOMETHING = 1, BROKEN = 0x8 | 0x10, KEEP = 2, NOW = 0x80 };
    struct look one = {file, SOMETHING, 0};
    char next;
    return poll(&one, 1, 0) && (one.is & BROKEN || !recv(file, &next, 1, KEEP | NOW));
}

static int events(int queue, const struct event *changes, int count, struct event *out, int most, const struct time *time)
{
    struct event left[count > 0 ? count : 1];
    int many = 0;
    for (int i = 0; i < count; i++) {
        struct event one = changes[i], first = one;
        if (one.filter == OWN && one.flags & ADD && one.how & SET_OFF) {
            first.flags = 0;
            if (!kevent(queue, &first, 1, 0, 0, 0) && !(one.flags & RECEIPT)) continue;
            // It was not there.
            if (one.flags & ONCE) one.flags = one.flags & ~ONCE | STAYS;
            first.flags = one.flags & ~RECEIPT;
            first.how = one.how & ~SET_OFF;
            // What is wrong with it is told of the whole one.
            kevent(queue, &first, 1, 0, 0, 0);
        }
        left[many++] = one;
    }
    int told = many || most ? kevent(queue, left, many, out, most, time) : 0;
    // It says that a connection has ended if another thread has read what came before it counts it. Who reads
    // then goes round and round.
    for (int i = 0; i < told; i++) {
        if (out[i].filter == READ && out[i].flags & END && !out[i].data && !is_ended(out[i].id)) out[i].flags &= ~END;
    }
    return told;
}

__attribute__((used, section("__DATA,__interpose"))) static const void *const instead[][2] = {
    {whole, pthread_get_stackaddr_np}, {addresses, getaddrinfo}, {names, getnameinfo},
    {host, gethostbyname}, {host_of, gethostbyname2}, {host_at, gethostbyaddr},
    {events, kevent}, {start, pthread_cond_init}, {wait, pthread_cond_wait}, {wait_until, pthread_cond_timedwait},
    {wait_some, pthread_cond_timedwait_relative_np}, {wake_one, pthread_cond_signal},
    {wake_all, pthread_cond_broadcast}, {wake_thread, pthread_cond_signal_thread_np},
};
