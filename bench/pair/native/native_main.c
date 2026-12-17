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
/* PD_STEP_MS: stretch each computation step, to test osdp_BUSY. One number for every step, or eight comma-separated numbers,
   one per step (for example the Cortex-M0 times at 48 MHz: 0,720,530,510,510,0,50,10). */
static unsigned step_ms[8];
static void n_step(int st) { if (st >= 0 && st < 8 && step_ms[st]) usleep(step_ms[st] * 1000u); }
/* PD_BAUD: pace the reader's replies to this baud rate (10 bit times per byte, 8N1), so native runs show real wire time.
   Each byte is written when its last bit would arrive. PD_TURN_MS: the reader's turnaround before each reply. */
static unsigned baud, turn_ms;
static void n_write(const uint8_t *p, size_t n)
{
  if (turn_ms) usleep(turn_ms * 1000u);
  if (!baud) { while (n) { ssize_t w = write(fd, p, n); if (w <= 0) return; p += w; n -= (size_t)w; } return; }
  struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);          /* one byte every 10 bit times, on an absolute clock (no drift) */
  long long ns = (long long)t.tv_sec * 1000000000LL + t.tv_nsec, step = 10LL * 1000000000LL / baud;
  for (size_t i = 0; i < n; i++) {
    ns += step; t.tv_sec = ns / 1000000000LL; t.tv_nsec = ns % 1000000000LL;
    clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL);
    if (write(fd, p + i, 1) != 1) return;
  }
}

int main(void)
{
  fd = posix_openpt(O_RDWR | O_NOCTTY); grantpt(fd); unlockpt(fd);
  struct termios t; tcgetattr(fd, &t); cfmakeraw(&t); tcsetattr(fd, TCSANOW, &t);
  pd_env env = { n_getc, n_write, 1000, &pair_ec_sw, NULL, 0, 0, 0, 0, 0, "native" };
  pd_boot_measure(&env);
  if (getenv("PD_STEP_MS")) {
    const char *s = getenv("PD_STEP_MS"); int k = 0;
    for (; k < 8 && *s; k++) { step_ms[k] = (unsigned)strtoul(s, (char **)&s, 10); if (*s == ',') s++; }
    if (k == 1) for (int i = 1; i < 8; i++) step_ms[i] = step_ms[0];
    env.step_hook = n_step;
  }
  if (getenv("PD_BAUD")) baud = (unsigned)atoi(getenv("PD_BAUD"));
  if (getenv("PD_TURN_MS")) turn_ms = (unsigned)atoi(getenv("PD_TURN_MS"));
  printf("PTY %s selftest_sw=%d\n", ptsname(fd), env.selftest_sw); fflush(stdout);
  pd_run(&env);
}
