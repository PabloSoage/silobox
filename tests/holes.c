// Files that grow, shrink and have holes, in pages that others have used before: each byte has to
// be the one that was written, or zero, also if a program has the file in its memory after it has
// grown, or runs it. Prints "good" or what is wrong.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define MOST (40 << 20)
static unsigned char wanted[MOST], got[MOST], from[6 << 20];

static unsigned next(void) {
    static unsigned seed = 1;
    seed = seed * 1103515245 + 12345;
    return seed >> 8;
}

// Writes `size` bytes at the end, little by little.
static int grow(int file, long from, long size) {
    for (long done = from; done < from + size; done += 1 << 20)
        if (pwrite(file, wanted + done, 1 << 20, done) != 1 << 20) return 0;
    return 1;
}

static const char *in_memory(int shares) {
    const long first = 20 << 20, size = MOST - (4 << 20);
    int file = open("/tmp/mapped", O_RDWR | O_CREAT | O_TRUNC, 0600);
    for (long i = 0; i < MOST; i++) wanted[i] = i * 7 + i / 4096 + shares;
    if (!grow(file, 0, first)) return "write";
    unsigned char *here = mmap(0, first, 3, shares ? MAP_SHARED : MAP_PRIVATE, file, 0);
    if (here == MAP_FAILED) return "mmap";
    if (memcmp(here, wanted, first)) return "what is in memory";
    memset(here + 5000, 9, 100000);
    if (shares) memset(wanted + 5000, 9, 100000);
    // It grows while it is there, and what is written has to be seen on both sides.
    if (!grow(file, first, size - first)) return "write more";
    wanted[first - 1] ^= 1;
    if (pwrite(file, wanted + first - 1, 1, first - 1) != 1) return "write one";
    // Nobody says whether one that is not shared sees it. On Linux it does, and on macOS, where it is
    // a copy from the start (COPIES), it does not.
#ifdef COPIES
    if (shares)
#endif
    if (here[first - 1] != wanted[first - 1]) return "what is written later";
    if (pread(file, got, size, 0) != size || memcmp(got, wanted, size)) return "what is in the file";
    unsigned char *all = mmap(0, size, PROT_READ, MAP_SHARED, file, 0);
    if (all == MAP_FAILED || memcmp(all, wanted, size)) return "all in memory";
    munmap(all, size);
    munmap(here, first);
    close(file);
    unlink("/tmp/mapped");
    return 0;
}

// This program, with much behind it, to be run after it has grown like any other file.
static const char *run(void) {
    int from_file = open("/proc/self/exe", O_RDONLY), file = open("/tmp/run", O_WRONLY | O_CREAT | O_TRUNC, 0700);
    long count, how;
    int status;
    while ((count = read(from_file, got, 5000)) > 0)
        if (write(file, got, count) != count) return "copy";
    for (how = 0; how < 20; how++)
        if (write(file, wanted, 1 << 20) != 1 << 20) return "copy more";
    close(file);
    int child = fork();
    if (!child) execl("/tmp/run", "run", "child", NULL), _exit(1);
    waitpid(child, &status, 0);
    unlink("/tmp/run");
    return status == 42 << 8 ? 0 : "run";
}

int main(int words, char **unused) {
    if (words > 1) return 42;
    const char *wrong = in_memory(0);
    if (!wrong) wrong = in_memory(1);
    if (!wrong) wrong = run();
    if (wrong) return puts(wrong), 1;
    for (int turn = 0; turn < 60; turn++) {
        long size = 0;
        int file = open("/tmp/holes", O_RDWR | O_CREAT | O_TRUNC, 0600);
        memset(wanted, 0, MOST);
        for (int step = 0; step < 12; step++) {
            long at = next() % 4 ? size + (next() % 3 ? 0 : next() % 3000000) : next() % (size + 1);
            long count = next() % (next() % 2 ? sizeof from : 9000);
            if (next() % 5 == 0) {
                long end = next() % (size + 5000000);
                if (end > MOST) end = MOST;
                if (ftruncate(file, end)) return puts("ftruncate"), 1;
                if (end < size) memset(wanted + end, 0, size - end);
                size = end;
                continue;
            }
            if (at + count > MOST) continue;
            memset(from, 1 + next() % 255, count);
            if (pwrite(file, from, count, at) != count) return puts("pwrite"), 1;
            memcpy(wanted + at, from, count);
            if (at + count > size) size = at + count;
        }
        if (lseek(file, 0, SEEK_END) != size) return puts("size"), 1;
        for (long done = 0; done < size;) {
            long read = pread(file, got + done, size - done, done);
            if (read <= 0) return puts("pread"), 1;
            done += read;
        }
        for (long i = 0; i < size; i++)
            if (got[i] != wanted[i]) return printf("turn %d, byte %ld of %ld: %d, not %d\n", turn, i, size, got[i], wanted[i]), 1;
        close(file);
        unlink("/tmp/holes");
    }
    puts("good");
}
