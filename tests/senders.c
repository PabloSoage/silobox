// Messages with who sends them, open files and addresses. Prints what comes.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

// Sends one with a file and a sender that says that it is this user.
static int with_all(int to, void *address, int size, unsigned user) {
    union { char bytes[CMSG_SPACE(4) + CMSG_SPACE(12)]; struct cmsghdr head; } beside = {0};
    struct iovec part = {"hello", 5};
    struct msghdr message = {address, size, &part, 1, &beside, sizeof beside, 0};
    struct cmsghdr *at = CMSG_FIRSTHDR(&message);
    int file = open("/etc/hostname", O_RDONLY);
    at->cmsg_level = SOL_SOCKET, at->cmsg_type = SCM_RIGHTS, at->cmsg_len = CMSG_LEN(4);
    memcpy(CMSG_DATA(at), &file, 4);
    at = CMSG_NXTHDR(&message, at);
    struct ucred who = {getpid(), user, getgid()};
    at->cmsg_level = SOL_SOCKET, at->cmsg_type = SCM_CREDENTIALS, at->cmsg_len = CMSG_LEN(12);
    memcpy(CMSG_DATA(at), &who, 12);
    int sent = sendmsg(to, &message, 0);
    close(file);
    // What the program has is as it was.
    memcpy(&who, CMSG_DATA(at), 12);
    if (who.uid != user) puts("it has been changed");
    return sent;
}

static void get(int from) {
    char text[16] = {0}, beside[256];
    struct iovec part = {text, 15};
    struct msghdr message = {0, 0, &part, 1, beside, sizeof beside, 0};
    int size = recvmsg(from, &message, MSG_DONTWAIT), files = 0;
    for (struct cmsghdr *at = CMSG_FIRSTHDR(&message); at; at = CMSG_NXTHDR(&message, at)) {
        files += at->cmsg_type == SCM_RIGHTS;
        if (at->cmsg_type == SCM_CREDENTIALS) {
            struct ucred who;
            memcpy(&who, CMSG_DATA(at), sizeof who);
            printf("from %d, %u %u: ", who.pid == getpid(), who.uid - getuid(), who.gid - getgid());
        }
    }
    printf("%d %s, %d files\n", size, text, files);
}

int main(void) {
    int pair[2], one = 1;
    socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
    printf("sent %d\n", with_all(pair[0], 0, 0, getuid()));
    get(pair[1]);
    struct ucred who;
    socklen_t size = sizeof who;
    getsockopt(pair[1], SOL_SOCKET, SO_PEERCRED, &who, &size);
    printf("other end: %d, %u %u\n", who.pid == getpid(), who.uid - getuid(), who.gid - getgid());
    // Who sends it is told to who wants to know it.
    setsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
    with_all(pair[0], 0, 0, getuid());
    get(pair[1]);
    if (write(pair[0], "alone", 5) != 5) return 1;
    get(pair[1]);
    // By the path of a file.
    struct sockaddr_un path = {AF_UNIX, "/tmp/senders"};
    unlink(path.sun_path);
    int named = socket(AF_UNIX, SOCK_DGRAM, 0), other = socket(AF_UNIX, SOCK_DGRAM, 0);
    bind(named, (void *)&path, sizeof path);
    printf("to a path %d\n", with_all(other, &path, sizeof path, getuid()));
    get(named);
    unlink(path.sun_path);
    // By a port, two at once.
    struct sockaddr_in net = {AF_INET, htons(53), {htonl(INADDR_LOOPBACK)}};
    int server = socket(AF_INET, SOCK_DGRAM, 0), client = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &one, 4);
    printf("bind %d\n", bind(server, (void *)&net, sizeof net));
    struct iovec parts[2] = {{"first", 5}, {"second", 6}};
    struct mmsghdr all[2] = {{{&net, sizeof net, &parts[0], 1}}, {{&net, sizeof net, &parts[1], 1}}};
    printf("two %d", sendmmsg(client, all, 2, 0));
    printf(", %u %u\n", all[0].msg_len, all[1].msg_len);
    usleep(10000);
    get(server), get(server);
    net.sin_port = 0;
    printf("%d", sendmmsg(client, all, 2, 0));
    printf(" %s\n", strerror(errno));
    if (getuid() == 0 && setresuid(1000, 1000, 1000)) return 1;
    printf("as root: %d", with_all(pair[0], 0, 0, 0));
    printf(" %s\n", strerror(errno));
}
