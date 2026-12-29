// Files that grow, shrink and have holes, in pages that others have used before: each byte has to
// be the one that was written, or zero. Prints "good" or what is wrong.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MOST (40 << 20)
static unsigned char wanted[MOST], got[MOST], from[6 << 20];

static unsigned next(void) {
    static unsigned seed = 1;
    seed = seed * 1103515245 + 12345;
    return seed >> 8;
}

int main(void) {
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
