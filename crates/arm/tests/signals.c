// What the C library does, with signals all the time: it has to be the same as without them. It is
// for Thumb, where they also come in the middle of an `it`.
//   signals HOW_MANY [ONLY THIS ONE]
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#define EACH 64

static volatile int times;
static void now(int n) { times += n > 0; }

static int compare(const void *a, const void *b) {
    int left = *(const int *)a, right = *(const int *)b;
    return left < right ? -1 : left > right;
}

static uint32_t sum(const void *at, int n) {
    const unsigned char *p = at;
    uint32_t all = 5381;
    while (n--) all = all * 33 + *p++;
    return all;
}

static char big[4096], other[4096];

static uint32_t text(int i) {
    char out[200];
    int n = snprintf(out, sizeof out, "%d %s %08x %5.3f %lld", i, "hello", i * 7, i / 3.0, i * 123456789LL);
    return sum(out, n);
}

static uint32_t sorted(int i) {
    static int all[256];
    for (int k = 0; k < 256; k++) all[k] = (int)((uint32_t)(i + k) * 2654435761u);
    qsort(all, 256, sizeof *all, compare);
    return sum(all, sizeof all);
}

static uint32_t copied(int i) {
    memset(other, 0, sizeof other);
    for (int k = 0; k < 4096; k++) big[k] = (char)(k * i);
    memcpy(other + i % 60, big + i % 7, 3000 + i % 100);
    return sum(other, sizeof other);
}

static uint32_t memory(int i) {
    uint32_t all = 0;
    char *p[20];
    for (int k = 0; k < 20; k++) {
        p[k] = malloc(i % 100 * k + 1);
        memset(p[k], k + i, i % 100 * k + 1);
    }
    for (int k = 0; k < 20; k++) {
        all = all * 3 + sum(p[k], i % 100 * k + 1);
        free(p[k]);
    }
    return all;
}

static uint32_t numbers(int i) {
    memset(big, 'a', 4000), big[4000] = 0;
    return strlen(big + i % 9) + strtoul("123456", 0, 10 + i % 5) + (uint32_t)(strtod("3.14159", 0) * 1e6);
}

static uint32_t written(int i) {
    static FILE *nowhere;
    if (!nowhere) nowhere = fopen("/dev/null", "w");
    return fprintf(nowhere, "%d %016llx\n", i, i * 1234567891011ull);
}

static uint32_t divided(int i) {
    return (uint64_t)i * 0x123456789abull / (i % 77 + 1) + i / (i % 13 + 1) + (i * 99991ull) % (i % 1000 + 1);
}

static const struct {
    const char *name;
    uint32_t (*work)(int);
} all[] = {{"text", text}, {"sorted", sorted}, {"copied", copied}, {"memory", memory},
           {"numbers", numbers}, {"written", written}, {"divided", divided}};
#define ALL ((int)(sizeof all / sizeof *all))

int main(int count, char **words) {
    int many = count > 1 ? atoi(words[1]) : 1000, only = count > 2 ? atoi(words[2]) : -1, wrong = 0;
    static uint32_t good[ALL][EACH];
    for (int w = 0; w < ALL; w++)
        for (int k = 0; k < EACH; k++) good[w][k] = all[w].work(k + 1);
    signal(SIGALRM, now);
    struct itimerval often = {{0, 50}, {0, 50}}, never = {{0, 0}, {0, 0}};
    setitimer(ITIMER_REAL, &often, 0);
    for (int w = 0; w < ALL; w++) {
        int bad = 0;
        for (int i = 0; (only < 0 || only == w) && i < many; i++) bad += all[w].work(i % EACH + 1) != good[w][i % EACH];
        if (bad) printf("%s: %d wrong\n", all[w].name, bad);
        wrong += bad;
    }
    setitimer(ITIMER_REAL, &never, 0);
    printf("%d wrong\n", wrong);
    return wrong != 0 || times == 0;
}
