// A program of macOS whose threads work together, for `apps.sh`. It is made without the SDK of Apple.
typedef struct { unsigned long id; short filter; unsigned short flags; unsigned how; long data; void *own; } Event;
typedef struct { long seconds, rest; } Time;
int dprintf(int, const char *, ...), alarm(unsigned), usleep(unsigned), close(int), dup(int), open(const char *, int);
int pthread_create(void **, void *, void *(*)(void *), void *), pthread_join(void *, void **);
int pthread_mutex_lock(long *), pthread_mutex_unlock(long *), pthread_cond_signal(long *);
int pthread_cond_wait(long *, long *), pthread_cond_timedwait_relative_np(long *, long *, const Time *);
int getaddrinfo(const char *, const char *, const void *, void **);
int kqueue(void), kevent(int, const Event *, int, Event *, int, const Time *);

static long lock[8] = {0x32AAABA7}, ping[6] = {0x3CB0B1BB}, pong[6] = {0x3CB0B1BB};
static int turn, queue;

static void *answers(void *nothing)
{
    for (int i = 0; i < 5000; i++) {
        pthread_mutex_lock(lock);
        while (!turn) pthread_cond_wait(ping, lock);
        turn = 0;
        pthread_cond_signal(pong);
        pthread_mutex_unlock(lock);
    }
    return 0;
}

// The numbers that others close are seen as files of this one that are not there any more.
static void *looks(void *nothing)
{
    long bad = 0;
    for (int i = 0; i < 3; i++) {
        void *found = 0;
        int own = open("/dev/null", 0);
        getaddrinfo("localhost.invalid", "80", 0, &found);
        if (close(own)) bad++;
    }
    return (void *)bad;
}

static volatile int sent, seen;

static void *sets_off(void *nothing)
{
    // As the runtime of Rust does: it makes the event and sets it off, all at once. Two together, for the
    // second to come while the first is told.
    Event event = {7, -10, 0x1 | 0x10, 0x1000000, 0, 0};
    int other = dup(queue);
    usleep(100000);
    while (sent < 4001) {
        for (int i = sent ? 0 : 1; i < 2; i++) {
            sent++;
            kevent(other, &event, 1, 0, 0, 0);
            for (volatile int j = 0; j < sent * 7 % 2000; j++);
        }
        while (seen < sent) usleep(10);
    }
    return 0;
}

int main(void)
{
    void *threads[8], *wrong;
    long bad = 0;
    alarm(60);
    pthread_create(threads, 0, answers, 0);
    for (int i = 0; i < 5000; i++) {
        pthread_mutex_lock(lock);
        turn = 1;
        pthread_cond_signal(ping);
        while (turn) pthread_cond_wait(pong, lock);
        pthread_mutex_unlock(lock);
    }
    pthread_join(threads[0], 0);
    pthread_mutex_lock(lock);
    int late = pthread_cond_timedwait_relative_np(ping, lock, &(Time){0, 1000000});
    pthread_mutex_unlock(lock);

    for (int i = 0; i < 8; i++) pthread_create(&threads[i], 0, looks, 0);
    for (int i = 0; i < 8; i++) {
        pthread_join(threads[i], &wrong);
        bad += (long)wrong;
    }

    Event event = {0};
    queue = kqueue();
    pthread_create(threads, 0, sets_off, 0);
    int got = 1;
    while (seen < 4001 && got == 1) {
        got = kevent(queue, 0, 0, &event, 1, &(Time){2, 0});
        seen = sent;
    }
    dprintf(1, "turns %d names %ld event %d %ld\n", late, bad, got, event.id);
    return 0;
}
