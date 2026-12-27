// Loops of random instructions, and what they leave: it has to be the same in a processor that has
// them as with the translator. Signals stop them in the middle all the time, which must not change
// anything. There are three kinds: floats, numbers, and numbers in Thumb.
//   loops [HOW MANY] [SEED] [show the last one, or do only that one] [without signals] [those not to do]...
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

static void some_float(void) {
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

// The same with numbers. Registers 0 to 7 are for them.
static uint32_t low(void) { return any(8); }
static uint32_t condition(void) { return any(4) ? 0xe0000000 : any(14) << 28; }

static void number(void) {
    when = condition();
    uint32_t d = low() << 12, n = low() << 16, m = low(), op = any(16) << 21, sets = any(2) << 20;
    if (op >> 23 == 1 << 0 && (op >> 21 & 12) == 8) sets = 1 << 20, d = 0;  // those that only look
    if ((op >> 21 & 13) == 13) n = 0;
    switch (any(20)) {
    default: put(op | sets | n | d | any(32) << 7 | any(4) << 5 | m); break;
    case 0: case 1: case 2: put(op | sets | n | d | low() << 8 | any(4) << 5 | 0x10 | m); break;
    case 3: case 4: case 5: put(0x02000000 | op | sets | n | d | any(4) * any(16) << 8 | any(256)); break;
    case 6: put(0x00000090 | any(2) << 21 | sets | low() << 16 | d | low() << 8 | m); if (!(code[size - 1] >> 21 & 1)) code[size - 1] &= ~0xf000u; break;
    case 7: {
        uint32_t l = low(), h = (l + 1 + any(7)) % 8;
        put(0x00800090 | any(4) << 21 | sets | h << 16 | l << 12 | low() << 8 | m);
        break;
    }
    case 8: put(0x03000000 | any(2) << 22 | any(16) << 16 | low() << 12 | any(4096)); break;  // movw, movt
    case 9: { uint32_t l = any(32); put(0x07a00050 | any(2) << 22 | any(32 - l) << 16 | low() << 12 | l << 7 | m); break; }  // bfx
    case 10: { uint32_t l = any(32); put(0x07c00010 | (l + any(32 - l)) << 16 | low() << 12 | l << 7 | (any(3) ? m : 15)); break; }  // bfi
    case 11: put(0x016f0f10 | low() << 12 | m); break;  // clz
    case 12: { static const uint32_t w[] = {0x06af0070, 0x06bf0070, 0x06ef0070, 0x06ff0070, 0x06bf0f30, 0x06bf0fb0, 0x06ff0f30}; uint32_t o = any(7); put(w[o] | low() << 12 | (o < 4 ? any(4) << 10 : 0) | m); break; }
    case 13: put(0x05080000 | any(2) << 23 | any(2) << 22 | any(2) << 20 | low() << 12 | any(32) * 4), code[size - 1] |= 1 << 23; break;  // memory
    case 14: put(0x08880000 | any(2) << 20 | (any(255) + 1)); break;  // several
    case 15: put(0x0710f010 | any(2) << 21 | low() << 16 | low() << 8 | m); break;  // div
    case 16: put(0x06100f10 | any(2) << 22 | n | low() << 12 | any(2) << 7 | m), put(0x06800fb0 | n | low() << 12 | m); break;  // parts, and sel
    case 17: {  // a jump over some
        uint32_t w = any(14) << 28 | 0x0a000000, count = any(3) + 1;
        when = 0, put(w | (count - 1));
        while (count--) when = 0xe0000000, put(op | 0x10000 * low() | low() << 12 | (any(2) << 20 | ((op >> 21 & 12) == 8) << 20) | low());
        break;
    }
    }
    if ((code[size - 1] >> 26 & 3) == 0 && (code[size - 1] >> 23 & 3) == 2 && !(code[size - 1] >> 20 & 1) && (code[size - 1] >> 28) != 15
        && ((code[size - 1] >> 25 & 1) == 0 ? (code[size - 1] & 0x90) != 0x90 && (code[size - 1] & 0x0fff0ff0) != 0x016f0f10 : (code[size - 1] >> 21 & 3) != 0 && (code[size - 1] >> 21 & 3) != 2))
        code[size - 1] |= 1 << 20;  // without that they are others
}

static uint16_t *half;
static void two(uint32_t a, uint32_t b) { half[size++] = a, half[size++] = b; }

static void thumb(int in_block) {
    uint32_t d = low(), n = low(), m = low();
    static const uint32_t ops[] = {0, 1, 2, 3, 4, 8, 10, 11, 13, 14};
    switch (any(12)) {
    case 0: half[size++] = any(3) << 11 | any(32) << 6 | m << 3 | d; break;
    case 1: half[size++] = 0x1800 | any(4) << 9 | m << 6 | n << 3 | d; break;
    case 2: half[size++] = 0x2000 | any(4) << 11 | d << 8 | any(256); break;
    case 3: case 4: half[size++] = 0x4000 | any(16) << 6 | m << 3 | d; break;
    case 5: half[size++] = (any(2) ? 0x4400 : 0x4600) | m << 3 | d; break;
    case 6: case 7: {  // a number
        uint32_t op = ops[any(10)], sets = any(2);
        n = (op == 2 || op == 3) && any(3) == 0 ? 15 : n;
        two(0xf000 | any(2) << 10 | op << 5 | sets << 4 | n, (any(8) | (any(3) == 0) * 1) << 12 | d << 8 | (any(255) + 1));
        break;
    }
    case 8: {  // moved
        uint32_t op = ops[any(10)], sets = any(2);
        n = (op == 2 || op == 3) && any(3) == 0 ? 15 : n;
        two(0xea00 | op << 5 | sets << 4 | n, any(8) << 12 | d << 8 | any(16) << 4 | m);
        break;
    }
    case 9: two(0xfa00 | any(4) << 5 | any(2) << 4 | n, 0xf000 | d << 8 | m); break;
    case 10: two(0xf8c8 | any(2) << 4, d << 12 | any(32) * 4); break;
    default:
        if (in_block) half[size++] = 0x4240 | m << 3 | d;
        else if (any(2)) {
            uint32_t count = any(3) + 1;  // cbz over some
            uint32_t at = size++;
            while (count--) thumb(1);
            half[at] = 0xb100 | any(2) << 11 | ((size - at - 2) & 31) << 3 | n;
            if (size - at < 2) half[at] = 0xbf00;
        } else {
            uint32_t c = any(14), count = any(4) + 1, mask = 0;
            for (uint32_t k = 1; k < count; k++) mask |= ((c & 1) ^ any(2)) << (4 - k);
            half[size++] = 0xbf00 | c << 4 | mask | 1 << (4 - count);
            while (count--) thumb(1);
        }
    }
}

extern void go(struct state *, uint32_t);
__asm__(".arm\n.type go,%function\ngo: push {r4-r11,lr}\n vpush {d8-d15}\n sub sp,sp,#4\n mov r12,r0\n mov r11,r1\n"
        "mov r3,#0\n vmsr fpscr,r3\n msr cpsr_fs,r3\n add r0,r12,#64\n vldm r0!,{d0-d15}\n vldm r0,{d16-d31}\n ldm r12,{r0-r8}\n push {r12}\n blx r11\n"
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
    int first = count > 3 && *words[3] == 'o' ? all - 1 : 0;
    for (int i = first; i < all; i++) {
        seed = start * 0x9e3779b97f4a7c15ull ^ (uint64_t)(i + 1) * 0xbf58476d1ce4e5b9ull;
        any(9), any(9);
        few = any(4) != 0;
        size = 0;
        when = 0xe0000000;
        int kind = i % 3;
        half = (uint16_t *)code;
        if (kind == 2) {
            two(0xf04f, 0x0a00 | (any(60) + 1));
            for (int k = any(12); k > 0; k--) thumb(0);
            int top = size;
            for (int k = any(40) + 1; k > 0; k--) thumb(0);
            two(0xf1ba, 0x0a01);
            uint32_t far = (uint32_t)(top - size - 2);
            two(0xf440 | (far >> 11 & 63), 0x8000 | (far >> 17 & 1) << 13 | (far >> 18 & 1) << 11 | (far & 0x7ff));
            for (int k = any(12); k > 0; k--) thumb(0);
            half[size++] = 0x4770;
            size = (size + 1) / 2;
        }
        void (*one)(void) = kind == 0 ? some_float : number;
        int before = any(12), inside = any(30) + 1, after = any(12);
        if (kind != 2) {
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
        }
        for (int k = 5; i == all - 1 && k < count; k++) {
            // Or something else in its place: WHERE=WHAT.
            char *what = strchr(words[k], '=');
            if (kind == 2) half[atoi(words[k])] = what ? strtoul(what + 1, 0, 16) : 0xbf00;
            else code[atoi(words[k])] = 0xe1a00000;
        }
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
        go(&s, (uint32_t)code | (kind == 2));
        // Again, with nothing in the middle.
        first = s, s = start;
        sigprocmask(SIG_BLOCK, &alarms, 0);
        go(&s, (uint32_t)code | (kind == 2));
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
