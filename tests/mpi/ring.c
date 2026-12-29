// Who there is, how long a message takes, and how much goes through, from the first to the last one.
#include <mpi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
// The clock of MPI can be another one before it starts.
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
int main(int c, char **v) {
    double at = now(); MPI_Init(&c, &v); int me, all, n, nodes = 0; char host[MPI_MAX_PROCESSOR_NAME];
    MPI_Comm_rank(MPI_COMM_WORLD, &me); MPI_Comm_size(MPI_COMM_WORLD, &all); MPI_Get_processor_name(host, &n);
    MPI_Comm near; MPI_Comm_split_type(MPI_COMM_WORLD, MPI_COMM_TYPE_SHARED, me, MPI_INFO_NULL, &near);
    int first, one; MPI_Comm_rank(near, &first); one = !first; MPI_Allreduce(&one, &nodes, 1, MPI_INT, MPI_SUM, MPI_COMM_WORLD);
    double ready = now() - at, most; MPI_Reduce(&ready, &most, 1, MPI_DOUBLE, MPI_MAX, 0, MPI_COMM_WORLD);
    char *b = calloc(1, 4 << 20); double small = 0, big = 0, sum;
    int to[2] = {all - 1, 1}; const char *what[2] = {"last", "next"};
    if (!me) printf("%d ranks in %d nodes, ready in %.3f s\n", all, nodes, most);
    for (int k = 0; k < 2 && all > 1; k++) {
        for (int s = 0; s < 2; s++) {
            int size = s ? 4 << 20 : 8, times = s ? 200 : 20000; MPI_Barrier(MPI_COMM_WORLD); double t = MPI_Wtime();
            for (int i = 0; i < times; i++) {
                if (!me) { MPI_Send(b, size, MPI_CHAR, to[k], 0, MPI_COMM_WORLD); MPI_Recv(b, size, MPI_CHAR, to[k], 0, MPI_COMM_WORLD, MPI_STATUS_IGNORE); }
                if (me == to[k]) { MPI_Recv(b, size, MPI_CHAR, 0, 0, MPI_COMM_WORLD, MPI_STATUS_IGNORE); MPI_Send(b, size, MPI_CHAR, 0, 0, MPI_COMM_WORLD); }
            }
            t = (MPI_Wtime() - t) / times / 2; if (s) big = size / t / 1e9; else small = t * 1e6;
        }
        if (!me) printf("to the %s: %.2f us, %.2f GB/s\n", what[k], small, big);
    }
    double t = MPI_Wtime(), x = me; for (int i = 0; i < 5000; i++) MPI_Allreduce(&x, &sum, 1, MPI_DOUBLE, MPI_SUM, MPI_COMM_WORLD);
    if (!me) printf("allreduce: %.2f us\n", (MPI_Wtime() - t) / 5000 * 1e6);
    MPI_Finalize(); return 0;
}
