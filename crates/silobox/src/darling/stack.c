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

__attribute__((used, section("__DATA,__interpose"))) static const void *const instead[2] = {
    whole, pthread_get_stackaddr_np,
};
