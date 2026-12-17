/* Native build of the pairing reader, on a pseudo-terminal, to test against host/pair_acu.py before the board.
 * Cycle counts here are nanoseconds (mhz=1000). */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <poll.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <sys/random.h>
#include "../pd.h"
#include "../spake2p.h"

void pd_boot_measure(pd_env *env);
static int fd;
uint32_t pair_cycles(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint32_t)(t.tv_sec * 1000000000ull + t.tv_nsec); }
int pair_random(uint8_t *out, size_t n) { return getrandom(out, n, 0) == (ssize_t)n ? 0 : -1; }
static int n_getc(uint32_t ms) { struct pollfd p = { fd, POLLIN, 0 }; if (poll(&p, 1, (int)ms) <= 0) return -1; uint8_t c; return read(fd, &c, 1) == 1 ? c : -1; }
static unsigned step_ms;
static void n_step(void) { if (step_ms) usleep(step_ms * 1000u); }   /* PD_STEP_MS: stretch each computation step, to test osdp_BUSY */
static void n_write(const uint8_t *p, size_t n) { while (n) { ssize_t w = write(fd, p, n); if (w <= 0) return; p += w; n -= (size_t)w; } }

int main(void)
{
  fd = posix_openpt(O_RDWR | O_NOCTTY); grantpt(fd); unlockpt(fd);
  struct termios t; tcgetattr(fd, &t); cfmakeraw(&t); tcsetattr(fd, TCSANOW, &t);
  pd_env env = { n_getc, n_write, 1000, &pair_ec_sw, NULL, 0, 0, 0, 0, 0, "native" };
  pd_boot_measure(&env);
  if (getenv("PD_STEP_MS")) { step_ms = (unsigned)atoi(getenv("PD_STEP_MS")); env.step_hook = n_step; }
  printf("PTY %s selftest_sw=%d\n", ptsname(fd), env.selftest_sw); fflush(stdout);
  pd_run(&env);
}
