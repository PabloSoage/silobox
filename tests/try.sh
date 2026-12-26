cat > p.c <<'END'
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/mach_time.h>
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
extern char **environ;
int sandbox_init(const char *, uint64_t, char **);
#define K(x) do { kern_return_t r = (x); if (r) { printf("%s: %d %s\n", #x, r, mach_error_string(r)); fflush(stdout); } } while (0)
struct out { mach_msg_header_t h; mach_msg_body_t b; mach_msg_port_descriptor_t d; uint64_t v[2]; };
struct in { struct out m; mach_msg_max_trailer_t t; };
static double now(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1e3; }
static void put(mach_port_t to, mach_port_t right, uint64_t a, uint64_t b, int kind) {
    struct out m = {0};
    m.h.msgh_bits = MACH_MSGH_BITS_SET(MACH_MSG_TYPE_COPY_SEND, 0, 0, MACH_MSGH_BITS_COMPLEX);
    m.h.msgh_remote_port = to; m.h.msgh_size = sizeof m; m.b.msgh_descriptor_count = 1;
    m.d.name = right; m.d.disposition = kind; m.d.type = MACH_MSG_PORT_DESCRIPTOR; m.v[0] = a; m.v[1] = b;
    K(mach_msg(&m.h, MACH_SEND_MSG, sizeof m, 0, 0, 0, 0));
}
static mach_port_t get(mach_port_t from, uint64_t *v) {
    struct in m = {0};
    K(mach_msg(&m.m.h, MACH_RCV_MSG, 0, sizeof m, from, 0, 0));
    if (v) memcpy(v, m.m.v, 16);
    return m.m.d.name;
}
static mach_port_t new_port(void) {
    mach_port_t p; K(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p));
    K(mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND)); return p;
}
#define AT 0x300000000000ull
#define BIG (256ull << 30)
#define CODE 0x100000000000ull
static long lost(void) {
    long lost = 0; double t = now();
    while (now() - t < 1e6) { unsigned long got;
        __asm__ volatile("mov x18, #0x1234\n mov x9, #0x40000\n 1: subs x9, x9, #1\n b.ne 1b\n mov %0, x18" : "=r"(got) :: "x9", "cc");
        lost += got != 0x1234; }
    return lost;
}
int main(int n, char **a) {
    setvbuf(stdout, 0, _IONBF, 0);
    if (n > 1) {
        mach_port_array_t ports; mach_msg_type_number_t count;
        K(mach_ports_lookup(mach_task_self(), &ports, &count));
        mach_port_t top = ports[0], mine = new_port(); uint64_t v[2];
        char *e = 0;
        double t = now();
        if (sandbox_init("(version 1)(deny default)(allow process-fork)(allow signal (target pgrp))(allow process-info*)(allow sysctl-read)(allow system-info)(allow mach-per-user-lookup)", 0, &e)) printf("sandbox %s\n", e);
        double t1 = now();
        put(top, mine, a[1][0], 0, MACH_MSG_TYPE_MAKE_SEND);
        mach_port_t entry = get(mine, v);
        mach_vm_address_t at = AT; double t2 = now();
        K(mach_vm_map(mach_task_self(), &at, BIG, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, entry, 0, 0, 3, 3, VM_INHERIT_NONE));
        volatile uint32_t *s = (void *)AT;
        printf("%s: sandbox %.0f us, map of 256 GB %.0f us, found %x %x\n", a[1], t1 - t, now() - t2, s[0], s[(BIG - 4096) / 4]);
        if (a[1][0] == 'B') {
            put(top, mach_task_self(), 'B', 1, MACH_MSG_TYPE_COPY_SEND);
            while (!s[1]) usleep(100);
            int (*f)(void) = (void *)CODE; volatile int *d = (void *)(CODE + (1 << 20));
            printf("B: code %d, data %d\n", f(), *d); *d = 9; s[2] = 1;
            printf("B: x18 lost %ld\n", lost());
        } else {
            mach_port_t other = get(mine, v);
            uint32_t *c = mmap((void *)CODE, 1 << 14, 3, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
            c[0] = 0x52800540; c[1] = 0xd65f03c0; mprotect(c, 1 << 14, 5); sys_icache_invalidate(c, 8);
            int *d = mmap((void *)(CODE + (1 << 20)), 64 << 20, 3, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0); memset(d, 1, 64 << 20); *d = 7;
            vm_prot_t x, y; mach_vm_address_t to = CODE; double t = now();
            K(mach_vm_remap(other, &to, 1 << 14, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(), CODE, 1, &x, &y, VM_INHERIT_COPY)); double t1 = now();
            to = CODE + (1 << 20);
            K(mach_vm_remap(other, &to, 64 << 20, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(), to, 1, &x, &y, VM_INHERIT_COPY)); double t2 = now();
            for (int i = 0; i < 1000; i++) { to = CODE + (128 << 20) + (i << 15);
                K(mach_vm_remap(other, &to, 1 << 14, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(), CODE + (1 << 20), 1, &x, &y, VM_INHERIT_COPY)); }
            printf("A: copy code %.1f us, 64 MB %.1f us, each of 1000 %.2f us, max %d\n", t1 - t, t2 - t1, (now() - t2) / 1000, y);
            s[1] = 1; while (!s[2]) usleep(100);
            printf("A: data %d, result of its code %d\n", *d, ((int (*)(void))CODE)());
            printf("A: x18 lost %ld\n", lost());
        }
        return 0;
    }
    mach_port_t top = new_port(); K(mach_ports_register(mach_task_self(), &top, 1));
    uint32_t *s = mmap((void *)AT, BIG, 3, MAP_SHARED | MAP_ANON | MAP_FIXED, -1, 0); s[0] = 0xabc; s[(BIG - 4096) / 4] = 0xdef;
    memory_object_size_t size = BIG; mach_port_t entry; double t = now();
    kern_return_t r = mach_make_memory_entry_64(mach_task_self(), &size, AT, MAP_MEM_VM_SHARE | 3, &entry, 0);
    printf("entry %d of %llx in %.0f us\n", r, size, now() - t);
    pid_t p[2]; uint64_t v[2]; mach_port_t to[2];
    for (int i = 0; i < 2; i++) {
        char *args[] = {a[0], i ? "B" : "A", 0}; double t = now();
        posix_spawn(&p[i], a[0], 0, 0, args, environ); to[i] = get(top, v);
        printf("%c is there after %.0f us\n", (int)v[0], now() - t);
        put(to[i], entry, 0, 0, MACH_MSG_TYPE_COPY_SEND);
    }
    put(to[0], get(top, v), 0, 0, MACH_MSG_TYPE_COPY_SEND);
    int st; wait(&st); printf("end %x\n", st); wait(&st); printf("end %x\n", st);
}
END
sw_vers -productVersion
clang -O1 -o p p.c -Wl,-platform_version,macos,11.0,12.0 2>&1 | grep -A3 error; ./p; echo "$?"; ./p | grep after
