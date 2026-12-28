/* What `silobox profile` has to tell: how much time each function takes. */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#define KEEP __attribute__((noinline, noclone))

static volatile unsigned long sink;

static double used(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* Turns so many times. */
#define WORK(n) for (int i = 0; i < (n) * 500000; i++) sink += i

KEEP static void sixty(void) { WORK(6); sink++; }
KEEP static void thirty(void) { WORK(3); sink++; }
KEEP static void ten(void) { WORK(1); sink++; }
KEEP static void middle(void) { thirty(); ten(); sink++; }

KEEP static void *other(void *time) {
    double end = used() + *(double *)time;
    while (used() < end) sixty();
    return 0;
}

KEEP static void *idle(void *time) {
    usleep(*(double *)time * 1e6);
    return 0;
}

int main(int count, char **arguments) {
    double time = count > 1 ? atof(arguments[1]) : 2;
    if (count > 2) {
        pthread_t one, two;
        double half = time / 2;
        pthread_create(&one, 0, other, &half);
        pthread_create(&two, 0, idle, &time);
        pthread_join(one, 0);
        pthread_join(two, 0);
        return 0;
    }
    double end = used() + time;
    while (used() < end) {
        sixty();
        middle();
    }
    puts("done");
    return 0;
}