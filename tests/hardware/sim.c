// SPDX-License-Identifier: GPL-2.0
// Hardware that is not there, for the tests: Linux sees it as if it were. Only for computers to throw away.
//
// - uio: four registers in a page, as what is in the AXI bus of an FPGA. When 1 is written in the third one, the
//   fourth gets the product of the first two, and there is an interrupt.
// - xvc0: a JTAG chain with one chip, with the call of the driver of Xilinx (XVC).
// - gpio: pins 0 and 1 are joined by a wire. i2c: a memory of 256 bytes at 0x50. spi: what goes out comes in.
// - pwm: one output.
#include <linux/gpio/driver.h>
#include <linux/i2c.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/platform_device.h>
#include <linux/pwm.h>
#include <linux/spi/spi.h>
#include <linux/uaccess.h>
#include <linux/uio_driver.h>
#include <linux/version.h>

static struct platform_device *parent;

static u32 *registers;
static struct task_struct *worker;
static struct uio_info uio = { .name = "axi_sim", .version = "1", .irq = UIO_IRQ_CUSTOM };

static int work(void *unused)
{
	while (!kthread_should_stop()) {
		if (READ_ONCE(registers[2]) == 1) {
			WRITE_ONCE(registers[3], registers[0] * registers[1]);
			WRITE_ONCE(registers[2], 0);
			uio_event_notify(&uio);
		}
		usleep_range(200, 400);
	}
	return 0;
}

// The chain: the sixteen states of IEEE 1149.1, and only the register that says which chip it is.
#define IDCODE 0x04b31093
static const u8 next[16][2] = {
	{1, 0}, {1, 2}, {3, 9}, {4, 5}, {4, 5}, {6, 8}, {6, 7}, {4, 8},
	{1, 2}, {10, 0}, {11, 12}, {11, 12}, {13, 15}, {13, 14}, {11, 15}, {1, 2},
};
static int state;
static u32 shift;
struct xvc { u32 opcode, length; u64 tms, tdi, tdo; };

static long xvc_ioctl(struct file *file, unsigned int what, unsigned long at)
{
	struct xvc x;
	u32 i;
	if (what != _IOWR('x', 1, struct xvc))
		return -ENOTTY;
	if (copy_from_user(&x, (void __user *)at, sizeof(x)))
		return -EFAULT;
	if (x.opcode != 1 || x.length > 4096)
		return -EINVAL;
	for (i = 0; i < x.length; i += 8) {
		u8 tms, tdi, tdo = 0;
		int b;
		if (get_user(tms, (u8 __user *)(uintptr_t)x.tms + i / 8) || get_user(tdi, (u8 __user *)(uintptr_t)x.tdi + i / 8))
			return -EFAULT;
		for (b = 0; b < 8 && i + b < x.length; b++) {
			if (state == 3)
				shift = IDCODE;
			if (state == 4) {
				tdo |= (shift & 1) << b;
				shift = shift >> 1 | (u32)(tdi >> b & 1) << 31;
			}
			state = next[state][tms >> b & 1];
		}
		if (put_user(tdo, (u8 __user *)(uintptr_t)x.tdo + i / 8))
			return -EFAULT;
	}
	return 0;
}
static const struct file_operations xvc_does = { .owner = THIS_MODULE, .unlocked_ioctl = xvc_ioctl };
static struct miscdevice xvc = { .minor = MISC_DYNAMIC_MINOR, .name = "xvc0", .fops = &xvc_does };

static int wire;
static int pin_get(struct gpio_chip *c, unsigned int n) { return n < 2 ? wire : 0; }
static int pin_in(struct gpio_chip *c, unsigned int n) { return 0; }
static int pin_out(struct gpio_chip *c, unsigned int n, int v) { if (n < 2) wire = v; return 0; }
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
static int pin_set(struct gpio_chip *c, unsigned int n, int v) { return pin_out(c, n, v); }
#else
static void pin_set(struct gpio_chip *c, unsigned int n, int v) { pin_out(c, n, v); }
#endif
static struct gpio_chip pins = {
	.label = "gpio_sim", .owner = THIS_MODULE, .base = -1, .ngpio = 4,
	.get = pin_get, .set = pin_set, .direction_input = pin_in, .direction_output = pin_out,
};

static u8 memory[256], cursor;
static int i2c_does(struct i2c_adapter *a, struct i2c_msg *m, int count)
{
	int i, j;
	for (i = 0; i < count; i++) {
		if (m[i].addr != 0x50)
			return -ENXIO;
		for (j = 0; j < m[i].len; j++) {
			if (m[i].flags & I2C_M_RD)
				m[i].buf[j] = memory[cursor++];
			else if (j == 0)
				cursor = m[i].buf[0];
			else
				memory[cursor++] = m[i].buf[j];
		}
	}
	return count;
}
static u32 i2c_can(struct i2c_adapter *a) { return I2C_FUNC_I2C | I2C_FUNC_SMBUS_EMUL; }
static const struct i2c_algorithm i2c_how = { .master_xfer = i2c_does, .functionality = i2c_can };
static struct i2c_adapter i2c = { .owner = THIS_MODULE, .name = "i2c_sim", .algo = &i2c_how };

static struct spi_controller *spi;
static int spi_does(struct spi_controller *c, struct spi_device *d, struct spi_transfer *t)
{
	if (t->rx_buf && t->tx_buf)
		memcpy(t->rx_buf, t->tx_buf, t->len);
	return 0;
}
static struct spi_board_info chip = { .modalias = "dh2228fv", .max_speed_hz = 1000000 };

static struct pwm_chip *pwm;
static int pwm_does(struct pwm_chip *c, struct pwm_device *d, const struct pwm_state *s) { return 0; }
static const struct pwm_ops pwm_how = { .apply = pwm_does };

static int __init begin(void)
{
	int e;
	parent = platform_device_register_simple("silobox_sim", -1, NULL, 0);
	if (IS_ERR(parent))
		return PTR_ERR(parent);
	registers = (u32 *)get_zeroed_page(GFP_KERNEL);
	uio.mem[0].name = "registers";
	uio.mem[0].addr = (phys_addr_t)(uintptr_t)registers;
	uio.mem[0].size = PAGE_SIZE;
	uio.mem[0].memtype = UIO_MEM_LOGICAL;
	e = uio_register_device(&parent->dev, &uio);
	pr_info("sim: uio %d\n", e);
	worker = kthread_run(work, NULL, "axi_sim");
	xvc.parent = &parent->dev;
	pr_info("sim: xvc %d\n", misc_register(&xvc));
	pins.parent = &parent->dev;
	pr_info("sim: gpio %d\n", gpiochip_add_data(&pins, NULL));
	i2c.dev.parent = &parent->dev;
	pr_info("sim: i2c %d\n", i2c_add_adapter(&i2c));
	spi = spi_alloc_host(&parent->dev, 0);
	spi->bus_num = -1;
	spi->num_chipselect = 1;
	spi->transfer_one = spi_does;
	pr_info("sim: spi %d\n", spi_register_controller(spi));
	pr_info("sim: spidev %d\n", spi_new_device(spi, &chip) ? 0 : -1);
	pwm = pwmchip_alloc(&parent->dev, 1, 0);
	pwm->ops = &pwm_how;
	pr_info("sim: pwm %d\n", pwmchip_add(pwm));
	return 0;
}
// It stays until the computer is thrown away.
module_init(begin);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Hardware that is not there, for the tests of silobox");