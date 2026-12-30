/* How fast a program of Windows is at what differs from one way of running it to another: only calculating, using memory,
 * calling Windows, files, and threads that wait for others. Milliseconds of each one, the best of three.
 *
 * x86_64-w64-mingw32-gcc -O2 -static -o pc.exe pc.c; silobox app pc.exe [NAME...] */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static double now(void) {
    LARGE_INTEGER t, f;
    QueryPerformanceCounter(&t);
    QueryPerformanceFrequency(&f);
    return 1000.0 * t.QuadPart / f.QuadPart;
}

static volatile unsigned long long out;

static void whole(void) {
    unsigned long long a = 88172645463325252ull, s = 0;
    for (int i = 0; i < 200000000; i++) {
        a ^= a << 13, a ^= a >> 7, a ^= a << 17;
        if (a & 1) s += a; else s ^= a >> 3;
    }
    out = s;
}

static void with_points(void) {
    static double m[3][300][300];
    for (int i = 0; i < 300; i++)
        for (int j = 0; j < 300; j++) m[0][i][j] = i + j, m[1][i][j] = i - j, m[2][i][j] = 0;
    for (int n = 0; n < 4; n++)
        for (int i = 0; i < 300; i++)
            for (int k = 0; k < 300; k++)
                for (int j = 0; j < 300; j++) m[2][i][j] += m[0][i][k] * m[1][k][j];
    out = (unsigned long long)fabs(m[2][7][9]);
}

static int less(const void *a, const void *b) {
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

static void calls_by_pointer(void) {
    int n = 3000000, *all = malloc(n * sizeof *all);
    unsigned s = 1;
    for (int i = 0; i < n; i++) all[i] = s = s * 1103515245 + 12345;
    qsort(all, n, sizeof *all, less);
    out = all[n / 2];
    free(all);
}

static void memory(void) {
    size_t n = 64 << 20;
    char *a = malloc(n), *b = malloc(n);
    memset(a, 1, n);
    for (int i = 0; i < 20; i++) memcpy(i & 1 ? a : b, i & 1 ? b : a, n);
    out = a[n / 2];
    free(a), free(b);
}

static void windows(void) {
    HANDLE e = CreateEventA(0, 1, 1, 0);
    for (int i = 0; i < 300000; i++) WaitForSingleObject(e, 0);
    CloseHandle(e);
}

static void files(void) {
    char name[64], data[4096] = {1};
    DWORD done;
    for (int i = 0; i < 2000; i++) {
        sprintf(name, "pc-%d.tmp", i);
        HANDLE f = CreateFileA(name, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
        WriteFile(f, data, sizeof data, &done, 0);
        CloseHandle(f);
    }
    for (int i = 0; i < 2000; i++) sprintf(name, "pc-%d.tmp", i), DeleteFileA(name);
}

static HANDLE turn[2];

static DWORD WINAPI other(void *arg) {
    (void)arg;
    for (int i = 0; i < 20000; i++) WaitForSingleObject(turn[1], INFINITE), SetEvent(turn[0]);
    return 0;
}

static void turns(void) {
    turn[0] = CreateEventA(0, 0, 0, 0), turn[1] = CreateEventA(0, 0, 0, 0);
    HANDLE t = CreateThread(0, 0, other, 0, 0, 0);
    for (int i = 0; i < 20000; i++) SetEvent(turn[1]), WaitForSingleObject(turn[0], INFINITE);
    WaitForSingleObject(t, INFINITE);
}

int main(int count, char **names) {
    struct { const char *name; void (*f)(void); } all[] = {
        {"whole", whole}, {"points", with_points}, {"sort", calls_by_pointer}, {"memory", memory},
        {"calls", windows}, {"files", files}, {"turns", turns}};
    for (int i = 0; i < (int)(sizeof all / sizeof *all); i++) {
        /* All of them, or those that it is told. */
        int wanted = count < 2;
        for (int n = 1; n < count; n++) wanted |= !strcmp(names[n], all[i].name);
        if (!wanted) continue;
        double best = 1e18;
        for (int n = 0; n < 3; n++) {
            double t = now();
            all[i].f();
            t = now() - t;
            if (t < best) best = t;
        }
        printf("%s %.0f\n", all[i].name, best);
        fflush(stdout);
    }
    return 0;
}
