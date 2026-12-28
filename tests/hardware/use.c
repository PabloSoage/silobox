// Uses the hardware of sim.c, as any program of a container would. It says what goes well, by its name.
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <linux/gpio.h>
#include <linux/i2c.h>
#include <linux/i2c-dev.h>
#include <linux/spi/spidev.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

static int first(const char *pattern, int flags) {
    glob_t g;
    if (glob(pattern, 0, 0, &g)) return errno = ENOENT, -1;
    return open(g.gl_pathv[g.gl_pathc - 1], flags | O_CLOEXEC);
}
static void say(const char *name, int well) {
    if (well) printf("%s ", name);
    else printf("(%s: %s) ", name, strerror(errno));
}

static int axi(void) {
    int f = first("/dev/uio*", O_RDWR), count;
    if (f < 0) return 0;
    volatile uint32_t *r = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
    if (r == MAP_FAILED) return 0;
    r[0] = 6, r[1] = 7, r[3] = 0;
    __sync_synchronize();
    r[2] = 1;
    struct pollfd p = {f, POLLIN, 0};
    return poll(&p, 1, 3000) == 1 && read(f, &count, 4) == 4 && r[3] == 42;
}
struct xvc { uint32_t opcode, length; uint64_t tms, tdi, tdo; };
static int jtag(void) {
    int f = first("/dev/xvc*", O_RDWR);
    if (f < 0) return 0;
    // Five ones to the start, then to where the register goes out, and 32 bits of it.
    uint64_t tms = 0x1f | 0x2 << 5, tdi = 0, tdo = 0;
    struct xvc x = {1, 9, (uintptr_t)&tms, (uintptr_t)&tdi, (uintptr_t)&tdo};
    if (ioctl(f, _IOWR('x', 1, struct xvc), &x)) return 0;
    tms = 0x80000000, tdo = 0, x.length = 32;
    if (ioctl(f, _IOWR('x', 1, struct xvc), &x)) return 0;
    if (tdo != 0x04b31093) printf("[%llx] ", (unsigned long long)tdo);
    return tdo == 0x04b31093;
}
static int line(int chip, int n, uint64_t flags) {
    struct gpio_v2_line_request q = {.offsets = {n}, .num_lines = 1, .consumer = "test", .config.flags = flags};
    return ioctl(chip, GPIO_V2_GET_LINE_IOCTL, &q) ? -1 : q.fd;
}
static int gpio(void) {
    int chip = first("/dev/gpiochip*", O_RDWR);
    int out = line(chip, 0, GPIO_V2_LINE_FLAG_OUTPUT), in = line(chip, 1, GPIO_V2_LINE_FLAG_INPUT);
    if (out < 0 || in < 0) return 0;
    for (int v = 1; v >= 0; v--) {
        struct gpio_v2_line_values o = {v, 1}, i = {0, 1};
        if (ioctl(out, GPIO_V2_LINE_SET_VALUES_IOCTL, &o) || ioctl(in, GPIO_V2_LINE_GET_VALUES_IOCTL, &i) || (int)(i.bits & 1) != v) return 0;
    }
    return 1;
}
static int i2c(void) {
    int f = first("/dev/i2c-*", O_RDWR);
    uint8_t w[] = {16, 'h', 'e', 'y'}, r[3] = {0};
    struct i2c_msg put = {0x50, 0, 4, w}, get[] = {{0x50, 0, 1, w}, {0x50, I2C_M_RD, 3, r}};
    struct i2c_rdwr_ioctl_data one = {&put, 1}, two = {get, 2};
    return ioctl(f, I2C_RDWR, &one) == 1 && ioctl(f, I2C_RDWR, &two) == 2 && !memcmp(r, "hey", 3);
}
static int spi(void) {
    int f = first("/dev/spidev*", O_RDWR);
    char in[6] = "", out[] = "hello";
    struct spi_ioc_transfer t = {.tx_buf = (uintptr_t)out, .rx_buf = (uintptr_t)in, .len = 6};
    return ioctl(f, SPI_IOC_MESSAGE(1), &t) == 6 && !strcmp(in, out);
}
static int put(const char *pattern, const char *text) {
    int f = first(pattern, O_WRONLY);
    int well = f >= 0 && write(f, text, strlen(text)) == (ssize_t)strlen(text);
    if (f >= 0) close(f);
    return well;
}
static int pwm(void) {
    // The files of the output that this makes are only of root until udev says so.
    int well = put("/sys/class/pwm/pwmchip*/export", "0") && (put("/sys/class/pwm/pwmchip*/pwm0/period", "1000000") || errno == EACCES);
    put("/sys/class/pwm/pwmchip*/unexport", "0");
    return well;
}

int main(void) {
    say("axi", axi()), say("jtag", jtag()), say("gpio", gpio()), say("i2c", i2c()), say("spi", spi()), say("pwm", pwm());
    puts("");
}