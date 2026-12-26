#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <sandbox.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/ucontext.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
extern int __ulock_wait(uint32_t, void *, uint64_t, uint32_t); extern int __ulock_wake(uint32_t, void *, uint64_t);
static double now(void) { static mach_timebase_info_data_t t; if (!t.denom) mach_timebase_info(&t); return mach_absolute_time() * 1e-3 * t.numer / t.denom; }
static volatile int go = 1;
static void *spin(void *a) { while (go) { usleep(50); } return 0; }
static void lost(const char *what, int reg) {
  long n = 0, bad = 0; double end = now() + 2e6;
  while (now() < end) {
    uint64_t in = 0x1234567890abcdefull, out;
    for (int k = 0; k < 1000; k++) {
      if (reg == 18) __asm__ volatile("mov x18,%1\n mov x9,#2000\n1: subs x9,x9,#1\n b.ne 1b\n mov %0,x18" : "=r"(out) : "r"(in) : "x9", "cc");
      else __asm__ volatile("msr tpidr_el0,%1\n mov x9,#2000\n1: subs x9,x9,#1\n b.ne 1b\n mrs %0,tpidr_el0" : "=r"(out) : "r"(in) : "x9", "cc");
      n++; if (out != in) { if (!bad) printf("   first other value: %llx\n", out); bad++; }
    }
  }
  printf("%s: lost %ld of %ld\n", what, bad, n);
}
static void on(int s, siginfo_t *i, void *u) { ucontext_t *c = u; c->uc_mcontext->__ss.__x[0] = 77; c->uc_mcontext->__ss.__pc += 4; }
int main(void) {
  pthread_t t[8]; for (int i = 0; i < 8; i++) pthread_create(&t[i], 0, spin, 0);
  lost("x18", 18); lost("tpidr_el0", 0); go = 0; for (int i = 0; i < 8; i++) pthread_join(t[i], 0);
  uint32_t code[] = {0xd2800540, 0xd65f03c0};
  void *p = mmap(0, 16384, 3, MAP_PRIVATE | MAP_ANON, -1, 0); memcpy(p, code, 8);
  int r = mprotect(p, 16384, PROT_READ | PROT_EXEC); sys_icache_invalidate(p, 8); printf("rw to rx: %d (%s)", r, r ? strerror(errno) : ""); fflush(stdout); if (!r) printf(" runs: %d", ((int (*)(void))p)()); puts("");
  r = mprotect(p, 16384, 3); printf("back to rw: %d\n", r);
  p = mmap(0, 16384, 7, MAP_PRIVATE | MAP_ANON, -1, 0); printf("rwx: %s\n", p == MAP_FAILED ? strerror(errno) : "yes");
  p = mmap(0, 16384, 7, MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0); printf("rwx jit: %s\n", p == MAP_FAILED ? strerror(errno) : "yes");
  int f = open("/tmp/code", O_RDWR | O_CREAT | O_TRUNC, 0644); char page[16384] = {0}; memcpy(page, code, 8); write(f, page, 16384);
  p = mmap(0, 16384, PROT_READ | PROT_EXEC, MAP_PRIVATE, f, 0); printf("file rx: %s", p == MAP_FAILED ? strerror(errno) : "yes"); fflush(stdout); if (p != MAP_FAILED && !fork()) { _exit(((int (*)(void))p)()); } int st = 0; wait(&st); printf(" status %x\n", st);
  for (uint64_t a = 0x10000; a < 0x200000000ull; a *= 8) { p = mmap((void *)a, 16384, 3, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0); printf("fixed %llx: %s\n", a, p == MAP_FAILED ? strerror(errno) : "yes"); }
  mach_vm_address_t v = 0x400000; kern_return_t k = mach_vm_allocate(mach_task_self(), &v, 16384, VM_FLAGS_FIXED); printf("mach at 400000: %s\n", mach_error_string(k));
  struct sigaction sa = {0}; sa.sa_sigaction = on; sa.sa_flags = SA_SIGINFO; sigaction(SIGTRAP, &sa, 0);
  uint64_t x; double a = now(); for (int i = 0; i < 100000; i++) __asm__ volatile("mov x0,#1\n brk #7\n mov %0,x0" : "=r"(x)::"x0"); printf("brk by signal: %.2f us, x0=%llu\n", (now() - a) / 1e5, x);
  a = now(); for (int i = 0; i < 1000000; i++) getppid(); printf("getppid: %.0f ns\n", (now() - a) / 1e3);
  char *big = mmap(0, 64 << 20, 3, MAP_PRIVATE | MAP_ANON, -1, 0); memset(big, 1, 64 << 20);
  a = now(); for (int i = 0; i < 200; i++) { pid_t c = fork(); if (!c) _exit(0); waitpid(c, 0, 0); } printf("fork+exit+wait with 64 MB: %.0f us\n", (now() - a) / 200);
  char *err = 0; r = sandbox_init("(version 1)(allow default)(deny file-read* (subpath \"/Users\"))(deny file-write*)(allow file-write* (subpath \"/private/tmp\"))", 0, &err); printf("sandbox: %d %s\n", r, err ? err : "");
  printf("read /Users: %s\n", open("/Users", O_RDONLY) < 0 ? strerror(errno) : "yes"); printf("write /private/tmp: %s\n", open("/private/tmp/z", O_RDWR | O_CREAT, 0644) < 0 ? strerror(errno) : "yes"); printf("write /private/var/tmp: %s\n", open("/private/var/tmp/z", O_RDWR | O_CREAT, 0644) < 0 ? strerror(errno) : "yes");
  return 0;
}
