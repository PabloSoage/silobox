// Whether a program keeps its vector registers when it makes calls, when signals arrive, and when
// there are more threads than processors. For x86-64 and i386.
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>

#ifdef __x86_64__
// getpid
#define CALL "mov $39, %%eax; push %%rcx; syscall; pop %%rcx;"
#define ALSO , "r11"
#else
#define CALL "mov $20, %%eax; int $0x80;"
#define ALSO
#endif

static volatile int signals;

static void on_signal(int number) {
    (void)number;
    signals++;
    __asm__ volatile("pcmpeqd %%xmm0, %%xmm0; pcmpeqd %%xmm3, %%xmm3;"
                     "pcmpeqd %%xmm5, %%xmm5; pcmpeqd %%xmm7, %%xmm7" ::
                         : "xmm0", "xmm3", "xmm5", "xmm7");
}

// Fills the registers, makes a call or calculates for a while, and looks at them.
static int wrong(int calls, long times) {
    unsigned char in[128], out[128];
    for (int i = 0; i < 128; i++)
        in[i] = i * 7 + calls;
    for (long n = 0; n < times; n++) {
        int result;
        __asm__ volatile(
            "movdqu (%1), %%xmm0; movdqu 16(%1), %%xmm1; movdqu 32(%1), %%xmm2;"
            "movdqu 48(%1), %%xmm3; movdqu 64(%1), %%xmm4; movdqu 80(%1), %%xmm5;"
            "movdqu 96(%1), %%xmm6; movdqu 112(%1), %%xmm7;"
            "test %3, %3; jz 1f;" CALL "jmp 2f;"
            "1: mov $2000, %%eax; 3: dec %%eax; jnz 3b; 2:"
            "movdqu %%xmm0, (%2); movdqu %%xmm1, 16(%2); movdqu %%xmm2, 32(%2);"
            "movdqu %%xmm3, 48(%2); movdqu %%xmm4, 64(%2); movdqu %%xmm5, 80(%2);"
            "movdqu %%xmm6, 96(%2); movdqu %%xmm7, 112(%2)"
            : "=&a"(result)
            : "S"(in), "D"(out), "c"(calls)
            : "memory", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7" ALSO);
        if (memcmp(in, out, sizeof in))
            return 1;
    }
    return 0;
}

// Whether calls leave how to calculate as it was, in a program that has not used the registers yet: the
// processor may not write what it knows to be as at first.
static int forgets(void) {
#ifdef __x86_64__
    static unsigned char clean[4096] __attribute__((aligned(64)));
    unsigned after = 0;
    memcpy(clean, "\x7f\x03", 2);
    memcpy(clean + 24, "\x80\x1f", 2);
    __asm__ volatile("xor %%edx, %%edx; mov $7, %%eax; xrstor (%1); mov $200, %%ebx;"
                     "1: mov $39, %%eax; syscall; dec %%ebx; jnz 1b; stmxcsr %0"
                     : "+m"(after) : "r"(clean)
                     : "rax", "rbx", "rcx", "rdx", "r11", "memory", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
                       "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    return (after & ~0x3f) != 0x1f80;
#else
    return 0;
#endif
}

static void *work(void *which) {
    return (void *)(long)wrong((long)which & 1, 100000);
}

int main(void) {
    printf("alone %d %d\n", wrong(0, 100000), wrong(1, 100000) + 2 * forgets());
    signal(SIGALRM, on_signal);
    struct itimerval timer = {{0, 500}, {0, 500}};
    setitimer(ITIMER_REAL, &timer, 0);
    int calculating = wrong(0, 200000), calling = wrong(1, 300000);
    memset(&timer, 0, sizeof timer);
    setitimer(ITIMER_REAL, &timer, 0);
    printf("signals %d %d %d\n", calculating, calling, signals > 10);
    pthread_t threads[64];
    long all = 0;
    for (long i = 0; i < 64; i++)
        pthread_create(threads + i, 0, work, (void *)i);
    for (int i = 0; i < 64; i++) {
        void *result;
        pthread_join(threads[i], &result);
        all += (long)result;
    }
    printf("threads %ld\n", all);
    return 0;
}
