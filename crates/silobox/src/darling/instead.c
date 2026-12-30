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

__attribute__((used, section("__DATA,__interpose"))) static const void *const instead[][2] = {
    {whole, pthread_get_stackaddr_np}, {addresses, getaddrinfo}, {names, getnameinfo},
    {host, gethostbyname}, {host_of, gethostbyname2}, {host_at, gethostbyaddr},
};
