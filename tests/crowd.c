// More threads than processors that meet again and again at the same word, each time with another value:
// who wakes them all has to be done when those that there were are awake, and not wait for the new ones.
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

enum { THREADS = 70, ROUNDS = 300 };
static pthread_barrier_t barrier;
static int count;

static void *run(void *own) {
    for (int i = 0; i < ROUNDS; i++) {
        __atomic_add_fetch(&count, 1, __ATOMIC_RELAXED);
        pthread_barrier_wait(&barrier);
    }
    return own;
}

int main(void) {
    pthread_t all[THREADS];
    // It takes some milliseconds.
    alarm(20);
    pthread_barrier_init(&barrier, NULL, THREADS);
    for (int i = 0; i < THREADS; i++)
        if (pthread_create(&all[i], NULL, run, NULL)) return 1;
    for (int i = 0; i < THREADS; i++) pthread_join(all[i], NULL);
    puts(count == THREADS * ROUNDS ? "all together" : "BAD");
    return 0;
}
