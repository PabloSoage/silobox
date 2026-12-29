// What a program leaves in its memory is not to be seen by the next one that gets it. Each child
// first looks for the mark of the others in all that it can read, and then fills its data, its
// heap, its stack and new memory with it. Prints "nothing left" or how many times it was found.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static uint64_t data[8192] = {1}, bss[65536];

// It is never in memory as such before it is written: not in the program, nor in a register for long.
static uint64_t mark(void) {
    volatile uint64_t half = 0x51f0b0c5;
    return half << 32 | (half ^ 0x5a5a5a5a);
}

static void fill(uint64_t *at, size_t count) {
    for (size_t i = 0; i < count; i++) ((volatile uint64_t *)at)[i] = mark();
}

__attribute__((noinline)) static void fill_stack(void) {
    uint64_t deep[60000];
    fill(deep, 60000);
}

__attribute__((noinline)) static int look_in_stack(void) {
    volatile uint64_t deep[60000];
    int found = 0;
    for (int i = 0; i < 60000; i++) found += deep[i] == mark();
    return found;
}

static int look(int is_small) {
    int found = 0;
    // The memory of those that ask for none is kept for the next one, so most of them do not.
    if (is_small) {
        for (int i = 0; i < 65536; i++) found += ((volatile uint64_t *)bss)[i] != 0;
        for (int i = 1; i < 8192; i++) found += ((volatile uint64_t *)data)[i] != 0;
        return found + look_in_stack();
    }
    FILE *maps = fopen("/proc/self/maps", "r");
    unsigned long from[512], to[512];
    char line[512], rights[8];
    int count = 0;
    while (count < 512 && fgets(line, sizeof line, maps))
        if (sscanf(line, "%lx-%lx %7s", &from[count], &to[count], rights) == 3 && rights[0] == 'r' && !strstr(line, "[v")) count++;
    // Not closed: its memory would go, and it is in the list.
    for (int i = 0; i < count; i++)
        for (volatile uint64_t *p = (void *)from[i]; (unsigned long)p < to[i]; p++)
            if (*p == mark()) found++;
    // What has been given back and taken again too.
    uint64_t *heap = malloc(3 << 20), *wide = mmap(0, 4 << 20, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < (3 << 17); i++) found += ((volatile uint64_t *)heap)[i] == mark();
    for (int i = 0; i < (4 << 17); i++) found += wide[i] != 0;
    fill(heap, 3 << 17);
    fill(wide, 4 << 17);
    return found;
}

static int child(int is_small) {
    int found = look(is_small);
    fill(data, 8192);
    fill(bss, 65536);
    fill_stack();
    return found != 0;
}

int main(int count, char **words) {
    if (count > 1) return child(words[1][0] == 's');
    int bad = 0;
    for (int turn = 0; turn < 200; turn++) {
        int number = fork(), how, is_small = turn % 4 != 3;
        if (number == 0) {
            // Half of them as another user, whom it would matter more to.
            if (turn % 2 && setuid(1000)) _exit(2);
            // Some are only a child, and others another program.
            if (turn / 20 % 2) _exit(child(is_small));
            execl("/proc/self/exe", words[0], is_small ? "small" : "large", NULL);
            _exit(3);
        }
        waitpid(number, &how, 0);
        if (how && !bad++) printf("turn %d: code %d, signal %d\n", turn, WEXITSTATUS(how), WTERMSIG(how));
    }
    if (bad) printf("%d of 200 found something\n", bad);
    else puts("nothing left");
}
