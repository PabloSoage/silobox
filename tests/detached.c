// Threads that nobody waits for. In musl they take away their own stack, and then end.
// gcc -m32 -pthread detached.c
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

static int ended;

static void *work(void *x) {
    __sync_fetch_and_add(&ended, 1);
    return x;
}

int main(void) {
    static const int sizes[] = {0, 16 << 10, 8 << 20};
    for (int i = 0; i < 300; i++) {
        pthread_attr_t a;
        pthread_attr_init(&a);
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        if (sizes[i % 3]) pthread_attr_setstacksize(&a, sizes[i % 3]);
        pthread_t t;
        if (pthread_create(&t, &a, work, 0)) return 1;
        if (i % 10 == 0) usleep(1000);
    }
    usleep(200000);
    printf("ended %d\n", ended);
    return 0;
}
