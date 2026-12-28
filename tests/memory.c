// Mistakes for valgrind to find: something that was not written, something that was given back,
// something lost, and two threads that write the same.
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

static volatile int same;

static void *work(void *x) {
    for (int i = 0; i < 1000; i++) same++;
    return x;
}

int main(void) {
    volatile int *a = malloc(40), *b = malloc(4);
    if (*b) puts("x");
    free((void *)a);
    if (a[3]) puts("y");
    b = 0;
    pthread_t t[2];
    for (int i = 0; i < 2; i++) pthread_create(&t[i], 0, work, 0);
    for (int i = 0; i < 2; i++) pthread_join(t[i], 0);
    puts("end");
    return 0;
}
