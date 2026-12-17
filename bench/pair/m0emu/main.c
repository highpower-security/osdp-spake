/* Cortex-M0 emulation harness (see m0emu/run_m0emu.py): runs the benchmark's crypto, built for ARMv6-M, in an
 * emulator that rejects any instruction an M0 does not have.
 * Memory shared with the emulator host (0x20030000, 8 KB): results as 32-bit words at +0x000; input at +0x100
 * (mode word, then an ML-KEM-768 public key); outputs at +0x800 (shareV, K_shared, ML-KEM ciphertext).
 *   mode 1 (the reader): the RFC 9383 test vector, then the hybrid computation with the host's ML-KEM key.
 *   mode 2 (the controller's ML-KEM work, for reference): key generation, encapsulation, decapsulation.
 *   mode 3: the reader's ML-KEM encapsulation alone, with the host's key.   mode 4: SPAKE2+ alone (RFC 9383 vector).
 * Modes 3 and 4 exist so the stack and heap peak of each part can be read separately. */
#include <stdint.h>
#include <string.h>
#include "spake2p.h"

#define CYC (*(volatile uint32_t *)0xE0001004u)       /* the emulator serves its modeled M0 cycle count here, like DWT->CYCCNT */
volatile uint8_t AREA[0x2000] __attribute__((section(".result_area")));
#define RESULT ((volatile uint32_t *)(AREA))
#define IN_MODE (*(volatile uint32_t *)(AREA + 0x100))
#define IN_EK   ((const uint8_t *)(AREA + 0x110))

uint32_t pair_cycles(void) { return CYC; }
static uint32_t rs = 0x12345678u;
static int fill(uint8_t *o, size_t n) { while (n--) { rs ^= rs << 13; rs ^= rs >> 17; rs ^= rs << 5; *o++ = (uint8_t)rs; } return 0; }
int pair_random(uint8_t *o, size_t n) { return fill(o, n); }
int bench_mlkem768_keypair(uint8_t *pk, uint8_t *sk);
int bench_mlkem768_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
int bench_mlkem768_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);

void __attribute__((noinline)) m0emu_done(void) { for (;;) { __asm volatile(""); } }   /* the emulator stops here */
static uint8_t ek[MLKEM768_EK], dk[2400], ct[MLKEM768_CT], ss1[32], ss2[32];

int main(void)
{
  volatile uint32_t *r = RESULT; spake2p_timing t; static spake2p_result out; uint32_t c0;
  extern int pair_selftest_hybrid(const pair_ec *ec, const uint8_t *ek, spake2p_timing *t, spake2p_result *out);
  r[0] = 0xC0DE0001;
  if (IN_MODE == 1) {
    c0 = CYC; r[1] = (uint32_t)spake2p_selftest(&pair_ec_sw); r[2] = CYC - c0;          /* RFC 9383 vector, SPAKE2+ alone */
    r[10] = (uint32_t)pair_selftest_hybrid(&pair_ec_sw, IN_EK, &t, &out);              /* hybrid, with the host's key */
    r[11] = t.check_x; r[12] = t.share_y; r[13] = t.t_point; r[14] = t.z_point; r[15] = t.v_point; r[16] = t.transcript;
    r[17] = t.kem_encaps; r[18] = t.keys; r[19] = t.total;
    memcpy((void *)(AREA + 0x800), out.shareV, 65); memcpy((void *)(AREA + 0x850), out.k_shared, 32);
    memcpy((void *)(AREA + 0x880), out.kem_ct, MLKEM768_CT);
    memcpy((void *)(AREA + 0xCC0), out.confirmV, 32); memcpy((void *)(AREA + 0xCE0), out.expect_confirmP, 32);
  } else if (IN_MODE == 3) {
    c0 = CYC; r[5] = (uint32_t)bench_mlkem768_enc(ct, ss1, IN_EK); r[6] = CYC - c0;
  } else if (IN_MODE == 4) {
    c0 = CYC; r[1] = (uint32_t)spake2p_selftest(&pair_ec_sw); r[2] = CYC - c0;
  } else {
    c0 = CYC; r[3] = (uint32_t)bench_mlkem768_keypair(ek, dk); r[4] = CYC - c0;
    c0 = CYC; r[5] = (uint32_t)bench_mlkem768_enc(ct, ss1, ek); r[6] = CYC - c0;
    c0 = CYC; r[7] = (uint32_t)bench_mlkem768_dec(ss2, ct, dk); r[8] = CYC - c0;
    r[9] = memcmp(ss1, ss2, 32) == 0;
  }
  r[0] = 0xC0DE0002;
  m0emu_done();
  for (;;) {}
}
