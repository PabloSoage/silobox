// Loops of random instructions with floats, and what they leave: it has to be the same in a processor
// that has them as with the translator. Signals stop them in the middle all the time, which must not
// change anything.
//   floats [HOW MANY] [SEED] [show the last one] [without signals] [those not to do]...
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>

static struct state {
    uint32_t r[16];
    uint64_t d[32];
    uint32_t memory[64];
} s __attribute__((aligned(16)));

static uint64_t seed;
static uint32_t any(uint32_t most) {
    seed ^= seed << 13, seed ^= seed >> 7, seed ^= seed << 17;
    return (uint32_t)(seed >> 20) % most;
}

static uint32_t *code;
static int size;
static uint32_t when;
static void put(uint32_t w) { code[size++] = w | when; }

// The fields of a register, single or double. Few of them, so that they meet.
static int few;
static uint32_t pick(int dbl) { return dbl ? any(few ? 6 : 32) : any(few ? 12 : 32); }
static uint32_t vd(int dbl, uint32_t n) { return dbl ? (n & 15) << 12 | (n >> 4) << 22 : (n >> 1) << 12 | (n & 1) << 22; }
static uint32_t vn(int dbl, uint32_t n) { return dbl ? (n & 15) << 16 | (n >> 4) << 7 : (n >> 1) << 16 | (n & 1) << 7; }
static uint32_t vm(int dbl, uint32_t n) { return dbl ? (n & 15) | (n >> 4) << 5 : n >> 1 | (n & 1) << 5; }

static void one(void) {
    int z = any(3) == 0;
    uint32_t sz = z << 8, d = pick(z), n = pick(z), m = pick(z);
    static const uint32_t three[] = {0x0e300a00, 0x0e300a40, 0x0e200a00, 0x0e200a40, 0x0e800a00, 0x0e000a00,
                                     0x0e000a40, 0x0e100a00, 0x0e100a40, 0x0ea00a00, 0x0ea00a40, 0x0e900a00, 0x0e900a40};
    static const uint32_t two[] = {0x0eb00a40, 0x0eb00ac0, 0x0eb10a40, 0x0eb10ac0};
    when = any(6) ? 0xe0000000 : any(14) << 28;
    switch (any(16)) {
    default: put(three[any(13)] | sz | vd(z, d) | vn(z, n) | vm(z, m)); break;
    case 0: put(two[any(4)] | sz | vd(z, d) | vm(z, m)); break;
    case 1: put(0x0eb70ac0 | sz | vd(!z, pick(!z)) | vm(z, m)); break;  // between sizes
    case 2: put(0x0ebd0ac0 | any(2) << 16 | sz | vd(0, pick(0)) | vm(z, m)); break;  // to an integer
    case 3: put(0x0eb80a40 | any(2) << 7 | sz | vd(z, d) | vm(0, pick(0))); break;  // from one
    case 4: put(0x0eb40a40 | sz | vd(z, d) | vm(z, m)), put(0x0ef1fa10); break;  // compares
    case 5: put(0x0d800a00 | any(2) << 20 | sz | 8 << 16 | vd(z, d) | any(30)); break;  // memory
    case 6: put(0x0e000a10 | any(2) << 20 | vn(0, pick(0)) | any(8) << 12); break;  // a register
    case 7: {
        uint32_t t = any(4) * 2;
        put(0x0c400b10 | any(2) << 20 | (t + 1) << 16 | t << 12 | vm(1, pick(1)));  // two
        break;
    }
    case 8: put(0x0c880a00 | any(2) << 20 | sz | vd(z, z ? any(16) : any(28)) | (z ? any(2) * 2 + 2 : any(4) + 1)); break;
    case 9: put(0x0eb00a00 | sz | vd(z, d) | any(16) | any(16) << 16); break;  // a number
    case 10: put(0x0e800000 | any(8) << 12 | any(8) << 16 | any(8) | 0x00000000), size--, put(0x00800000 | any(8) << 12 | any(8) << 16 | any(8)); break;
    case 11:
        if (any(3) == 0) when = 0, put(0xf3000110 | (any(8) * 2) << 12 | (any(8) * 2) << 16 | any(8) * 2 | 0x40);  // veor
        break;
    }
}

extern void go(struct state *, uint32_t);
__asm__(".arm\n.type go,%function\ngo: push {r4-r11,lr}\n vpush {d8-d15}\n sub sp,sp,#4\n mov r12,r0\n mov r11,r1\n"
        "mov r3,#0\n vmsr fpscr,r3\n add r0,r12,#64\n vldm r0!,{d0-d15}\n vldm r0,{d16-d31}\n ldm r12,{r0-r8}\n push {r12}\n blx r11\n"
        "pop {r12}\n stm r12,{r0-r8}\n add r0,r12,#64\n vstm r0!,{d0-d15}\n vstm r0,{d16-d31}\n mov r0,#0\n vmsr fpscr,r0\n"
        "add sp,sp,#4\n vpop {d8-d15}\n pop {r4-r11,pc}\n");

static volatile int times;
static void now(int n) { times += n > 0; }

int main(int count, char **words) {
    int all = count > 1 ? atoi(words[1]) : 2000;
    uint64_t start = count > 2 ? strtoull(words[2], 0, 0) : 1;
    code = mmap(0, 1 << 16, 7, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    signal(SIGALRM, now);
    sigset_t alarms;
    sigemptyset(&alarms), sigaddset(&alarms, SIGALRM);
    struct itimerval often = {{0, 70}, {0, 70}};
    if (count < 5) setitimer(ITIMER_REAL, &often, 0);
    for (int i = 0; i < all; i++) {
        seed = start * 0x9e3779b97f4a7c15ull ^ (uint64_t)(i + 1) * 0xbf58476d1ce4e5b9ull;
        any(9), any(9);
        few = any(4) != 0;
        size = 0;
        when = 0xe0000000;
        int before = any(12), inside = any(30) + 1, after = any(12);
        put(0xe3a0a000 | (any(200) + 1));  // mov r10, times
        while (before-- > 0) one();
        int top = size;
        while (inside-- > 0) one();
        when = 0;
        put(0xe25aa001);  // subs r10, r10, #1
        put(0x1a000000 | ((top - size - 2) & 0xffffff));
        while (after-- > 0) one();
        when = 0;
        put(0xe12fff1e);
        for (int k = 5; i == all - 1 && k < count; k++) code[atoi(words[k])] = 0xe1a00000;
        __builtin___clear_cache((char *)code, (char *)(code + size));
        for (int k = 0; k < 9; k++) s.r[k] = any(1 << 30) >> any(30);
        s.r[8] = (uint32_t)s.memory;
        for (int k = 0; k < 32; k++) {
            double x = (any(2000) - 1000.0) / (1 + any(50));
            float y[2] = {(float)x, any(100) * 0.25f};
            if (any(2)) memcpy(&s.d[k], &x, 8); else memcpy(&s.d[k], y, 8);
        }
        for (int k = 0; k < 64; k++) { float y = (any(4000) - 2000.0f) / 16; memcpy(&s.memory[k], &y, 4); }
        if (count > 3 && i == all - 1) {
            for (int k = 0; k < size; k++) printf(".word 0x%08x\n", code[k]);
            fflush(stdout);
        }
        struct state start = s, first;
        go(&s, (uint32_t)code);
        // Again, with nothing in the middle.
        first = s, s = start;
        sigprocmask(SIG_BLOCK, &alarms, 0);
        go(&s, (uint32_t)code);
        sigprocmask(SIG_UNBLOCK, &alarms, 0);
        if (memcmp(&first, &s, sizeof s)) {
            printf("%d is not the same with signals\n", i);
            for (int k = 0; k < size; k++) printf(".word 0x%08x\n", code[k]);
            for (unsigned k = 0; k < sizeof s / 4; k++)
                if (((uint32_t *)&first)[k] != ((uint32_t *)&s)[k]) printf("+%d: %08x %08x\n", k, ((uint32_t *)&first)[k], ((uint32_t *)&s)[k]);
        }
        s.r[8] = 0;
        uint64_t sum = 0;
        for (uint32_t *p = (uint32_t *)&s; p < (uint32_t *)(&s + 1); p++) sum = (sum ^ *p) * 0x100000001b3ull, sum ^= sum >> 29;
        printf("%d %016llx\n", i, (unsigned long long)sum);
        if (count > 3 && i == all - 1) {
            for (int k = 0; k < 9; k++) printf("r%d %08x\n", k, s.r[k]);
            for (int k = 0; k < 64; k++) printf("s%d %08x\n", k, ((uint32_t *)s.d)[k]);
            for (int k = 0; k < 64; k++) printf("m%d %08x\n", k, s.memory[k]);
        }
    }
    fprintf(stderr, "%s\n", times ? "with signals" : "no signals");
}
