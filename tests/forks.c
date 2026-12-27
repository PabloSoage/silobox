/* Copies of a process with memory where Windows may have its own in another. The most that may fail
   is for how full it is. */
#include <stdio.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
int main() {
    int maps = 0, forks = 0, bad = 0;
    for (long i = 0; i < 256; i++) {
        char *at = (char *)((i < 128 ? 0x7df000000000L : 0x7ff000000000L) + i % 128 * (256L << 20));
        char *got = mmap(at, 128L << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
        if (got == at) { at[5] = i; maps++; }
    }
    for (int i = 0; i < 60; i++) {
        int pid = fork(), status = 1;
        if (pid == 0) _exit(0);
        if (pid < 0) { bad++; continue; }
        waitpid(pid, &status, 0);
        forks += status == 0;
    }
    printf("%d maps, %d forks, %d without memory\n", maps, forks, bad);
    return bad > 3;
}
