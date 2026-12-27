// Memory that a thread gives back, or whose rights it changes to others that also let write, is
// always there for the others: for them it can only be zeros again.
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

enum { SIZE = 64 * 4096, TIMES = 20000 };

static volatile char *memory;
static atomic_int over;

static void *use(void *unused) {
    while (!atomic_load(&over))
        for (int i = 0; i < SIZE; i += 512)
            memory[i] += 1;
    return unused;
}

int main(void) {
    memory = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) return 1;
    pthread_t threads[3];
    for (int i = 0; i < 3; i++)
        if (pthread_create(&threads[i], 0, use, 0)) return 2;
    for (int i = 0; i < TIMES; i++) {
        if (madvise((void *)memory, SIZE, MADV_DONTNEED)) return 3;
        // The same again, in the way that has the memory put anew.
        if (i % 8 == 0 && mmap((void *)memory, SIZE, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != memory)
            return 4;
    }
    atomic_store(&over, 1);
    for (int i = 0; i < 3; i++) pthread_join(threads[i], 0);
    madvise((void *)memory, SIZE, MADV_DONTNEED);
    for (int i = 0; i < SIZE; i++)
        if (memory[i]) return 5;
    puts("zeros ok");
    return 0;
}
