// What a container with the right to mount can do in its own space, and what a process that is the first
// of its own sees. The same has to be said on a real Linux. With "no" as its argument, all has to be
// refused.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static int bad;

static void check(const char *what, int good)
{
    if (!good) {
        printf("%s: wrong (%s)\n", what, strerror(errno));
        bad++;
    }
}

static void put(const char *path, const char *text)
{
    int f = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (f < 0 || write(f, text, strlen(text)) < 0) {
        printf("%s cannot be written: %s\n", path, strerror(errno));
        bad++;
    }
    close(f);
}

static int says(const char *path, const char *text)
{
    char buf[64] = "";
    int f = open(path, O_RDONLY);
    if (f < 0) return 0;
    if (read(f, buf, 63) < 0) buf[0] = 0;
    close(f);
    return !strcmp(buf, text);
}

static int is_mounted(const char *at)
{
    char line[1024], wanted[128];
    int found = 0;
    FILE *f = fopen("/proc/mounts", "r");
    snprintf(wanted, sizeof wanted, " %s ", at);
    while (fgets(line, sizeof line, f)) found |= strstr(line, wanted) != NULL;
    fclose(f);
    return found;
}

static long spawn(unsigned long flags)
{
#ifdef __aarch64__
    return syscall(SYS_clone, flags | SIGCHLD, 0, 0, 0, 0);
#else
    return syscall(SYS_clone, flags | SIGCHLD, 0, 0, 0, 0);
#endif
}

static int code_of(int pid)
{
    int s = 0;
    if (waitpid(pid, &s, 0) != pid) return -1;
    return WIFEXITED(s) ? WEXITSTATUS(s) : 1000 + WTERMSIG(s);
}

static void on_signal(int s) { (void)s; }

static int first(void)
{
    if (getpid() != 1 || getppid() != 0 || syscall(SYS_gettid) != 1) return 10;
    signal(SIGUSR1, on_signal);
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, NULL);
    int child = fork();
    if (!child) {
        if (getppid() != 1) _exit(11);
        _exit(kill(1, SIGUSR1) ? 12 : 0);
    }
    int code = code_of(child);
    if (code) return code;
    int got = 0;
    return sigwait(&set, &got) || got != SIGUSR1 ? 13 : 0;
}

int main(int argc, char **argv)
{
    char here[256];
    mkdir("/t", 0755);
    mkdir("/t/m", 0755);
    put("/t/m/under", "under");
    if (argc > 1 && !strcmp(argv[1], "no")) {
        check("mount", mount("none", "/t/m", "tmpfs", 0, NULL) < 0 && errno == EPERM);
        check("umount", umount("/t/m") < 0 && errno == EPERM);
        check("unshare", unshare(CLONE_NEWNS) < 0 && errno == EPERM);
        check("clone", spawn(CLONE_NEWPID) < 0 && errno == EPERM);
        printf("refused: %d wrong\n", bad);
        return bad != 0;
    }
    check("unshare", !unshare(CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC));
    check("private", !mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));

    check("tmpfs", !mount("none", "/t/m", "tmpfs", 0, "mode=755"));
    check("what it hides", access("/t/m/under", F_OK) < 0);
    put("/t/m/over", "over");
    check("current", !chdir("/t/m") && getcwd(here, sizeof here) && !strcmp(here, "/t/m"));
    check("above", !chdir("..") && getcwd(here, sizeof here) && !strcmp(here, "/t"));
    check("listed", is_mounted("/t/m"));
    check("busy", rmdir("/t/m") < 0);
    check("umount", !umount("/t/m"));
    check("not listed", !is_mounted("/t/m"));
    check("as before", says("/t/m/under", "under") && access("/t/m/over", F_OK) < 0);
    // With what is mounted in it.
    mkdir("/t/n", 0755);
    check("to move", !mount("none", "/t/m", "tmpfs", 0, NULL));
    put("/t/m/over", "over");
    mkdir("/t/m/in", 0755);
    check("in it", !mount("none", "/t/m/in", "tmpfs", 0, NULL));
    put("/t/m/in/deep", "deep");
    check("into itself", mount("/t/m", "/t/m/in", NULL, MS_MOVE, NULL) < 0 && errno == ELOOP);
    check("not mounted", mount("/t/n", "/t/m", NULL, MS_MOVE, NULL) < 0 && errno == EINVAL);
    check("move", !mount("/t/m", "/t/n", NULL, MS_MOVE, NULL));
    check("moved", says("/t/n/over", "over") && says("/t/n/in/deep", "deep"));
    check("left", says("/t/m/under", "under") && access("/t/m/over", F_OK) < 0);
    check("told", is_mounted("/t/n") && is_mounted("/t/n/in") && !is_mounted("/t/m"));
    check("where it goes", !chdir("/t/n/in") && getcwd(here, sizeof here) && !strcmp(here, "/t/n/in"));
    check("back", !chdir("/"));
    check("end of what is in it", !umount("/t/n/in"));
    check("end of it", !umount("/t/n"));
    check("umount of nothing", umount("/t/m") < 0 && errno == EINVAL);

    // In a file system of its own, as the one of a container may be an overlay already.
    mkdir("/t/o", 0755);
    check("its files", !mount("none", "/t/o", "tmpfs", 0, NULL));
    for (char **d = (char *[]){"low", "low/a", "low/a/b", "up", "work", "all", NULL}; *d; d++) {
        snprintf(here, sizeof here, "/t/o/%s", *d);
        mkdir(here, 0755);
    }
    put("/t/o/low/one", "one");
    put("/t/o/low/a/b/two", "two");
    put("/t/o/up/one", "mine");
    check("overlay", !mount("overlay", "/t/o/all", "overlay", 0,
                            "lowerdir=/t/o/low,upperdir=/t/o/up,workdir=/t/o/work"));
    check("the first wins", says("/t/o/all/one", "mine"));
    check("from below", says("/t/o/all/a/b/two", "two"));
    put("/t/o/all/a/b/two", "changed");
    check("changed", says("/t/o/all/a/b/two", "changed"));
    check("not below", says("/t/o/low/a/b/two", "two"));
    check("full", rmdir("/t/o/all/a") < 0 && (errno == ENOTEMPTY || errno == EEXIST));
    put("/t/o/all/a/new", "new");
    check("new", says("/t/o/up/a/new", "new") && access("/t/o/low/a/new", F_OK) < 0);
    // Over its own upper directory, by what is open of it, as Darling does.
    int upper = open("/t/o/up", O_PATH | O_DIRECTORY);
    snprintf(here, sizeof here, "/proc/self/fd/%d", upper);
    check("overlay moved", !mount("/t/o/all", here, NULL, MS_MOVE, NULL));
    check("where it was", access("/t/o/all/one", F_OK) < 0 && !is_mounted("/t/o/all"));
    check("where it is", says("/t/o/up/a/b/two", "changed") && is_mounted("/t/o/up"));
    check("its place is free", !rmdir("/t/o/all"));
    close(upper);
    check("end of overlay", !umount("/t/o/up"));
    check("end of its files", !umount("/t/o"));

    int f = open("/proc/self/ns/mnt", O_RDONLY);
    check("open a space", f >= 0);
    struct stat before, after, users, of;
    stat("/proc/self/ns/mnt", &before);
    check("another one", !unshare(CLONE_NEWNS) && !stat("/proc/self/ns/mnt", &after) && before.st_ino != after.st_ino);
    // NS_GET_USERNS, NS_GET_NSTYPE
    int u = -1;
    for (int i = 0; i < 9; i++) close(u), u = ioctl(f, 0xb701);
    check("whose it is", u >= 0 && !fstat(u, &of) && !stat("/proc/self/ns/user", &users) && of.st_ino == users.st_ino);
    check("what it is", ioctl(f, 0xb703) == CLONE_NEWNS);
    close(u);
    check("enter it", !setns(f, CLONE_NEWNS));
    close(f);
    check("the first again", !stat("/proc/self/ns/mnt", &after) && before.st_ino == after.st_ino);

    long child = spawn(CLONE_NEWPID);
    if (!child) _exit(first());
    int code = child < 0 ? -1 : code_of(child);
    if (code) printf("the first one: %d\n", code), bad++;

    // A lot of memory of another, and up to where there is.
    enum { SIZE = 20 << 20 };
    char *mine = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *shared = mmap(0, SIZE + 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(shared + SIZE, 4096);
    for (int i = 0; i < SIZE; i += 97) mine[i] = i / 97;
    int go[2], back[2];
    char c = 0;
    if (pipe(go) || pipe(back)) return 2;
    child = fork();
    if (!child) {
        c = write(back[1], "x", 1) == 1 && read(go[0], &c, 1) == 1 ? 0 : 1;
        _exit(c || memcmp(shared, mine, SIZE) ? 1 : 0);
    }
    if (read(back[0], &c, 1) != 1) return 2;
    struct iovec from = {mine, SIZE}, to = {shared, SIZE + 4096};
    check("write to another", process_vm_writev(child, &from, 1, &to, 1, 0) == SIZE);
    memset(shared, 0, SIZE);
    from.iov_base = shared;
    struct iovec there = {shared, SIZE};
    check("read of another", process_vm_readv(child, &from, 1, &there, 1, 0) == SIZE);
    check("the same", !memcmp(shared, mine, SIZE));
    from.iov_len = 8192;
    there.iov_base = shared + SIZE - 4096 - 100;
    there.iov_len = 8192;
    check("up to its end", process_vm_readv(child, &from, 1, &there, 1, 0) == 4196);
    if (write(go[1], "x", 1) != 1) return 2;
    check("what it has", code_of(child) == 0);

    printf("spaces: %d wrong\n", bad);
    return bad != 0;
}
