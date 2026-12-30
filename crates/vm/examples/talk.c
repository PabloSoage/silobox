// The first program of the machine of `talk.rs`: says hello, gives back all that comes to the port 7, and ends with the 8.
#define _GNU_SOURCE
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/vm_sockets.h>
static struct sockaddr_vm at(unsigned cid, unsigned port) {
    struct sockaddr_vm a = {.svm_family = AF_VSOCK, .svm_cid = cid, .svm_port = port};
    return a;
}
static int wait_at(unsigned port) {
    int s = socket(AF_VSOCK, SOCK_STREAM, 0);
    struct sockaddr_vm a = at(VMADDR_CID_ANY, port);
    if (bind(s, (void *)&a, sizeof a) || listen(s, 16)) abort();
    return s;
}
static void *back(void *given) {
    int s = (long)given;
    char *all = malloc(1 << 18);
    for (long n; (n = read(s, all, 1 << 18)) > 0;)
        for (long done = 0, now; done < n; done += now)
            if ((now = write(s, all + done, n - done)) <= 0) goto end;
end:
    close(s);
    free(all);
    return 0;
}
static void *serve(void *given) {
    for (int s = (long)given;;) {
        long one = accept(s, 0, 0);
        pthread_t thread;
        pthread_create(&thread, 0, back, (void *)one);
        pthread_detach(thread);
    }
}
int main(void) {
    int echo = wait_at(7), end = wait_at(8), s = socket(AF_VSOCK, SOCK_STREAM, 0);
    struct sockaddr_vm a = at(VMADDR_CID_HOST, 1);
    if (connect(s, (void *)&a, sizeof a)) abort();
    if (write(s, "hello", 5) != 5) abort();
    close(s);
    pthread_t thread;
    pthread_create(&thread, 0, serve, (void *)(long)echo);
    accept(end, 0, 0);
    reboot(RB_AUTOBOOT);
}
