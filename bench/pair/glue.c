/* Shared by the board and native builds: ML-KEM hook, RNG for mlkem-native, and the boot measurements. */
#include <string.h>
#include "pd.h"
#include "spake2p.h"

int bench_mlkem768_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int bench_random(uint8_t *out, size_t len) { return pair_random(out, len); }
int pair_mlkem768_enc(uint8_t ct[MLKEM768_CT], uint8_t ss[32], const uint8_t ek[MLKEM768_EK]) { return bench_mlkem768_enc(ct, ss, ek); }

/* Self-tests with RFC 9383's vector on each back end, and what a keypad reader would add: deriving its
 * own record from a typed code (PBKDF2-SHA256 for w0 || w1, then L = w1*G). */
void pd_boot_measure(pd_env *env)
{
  env->selftest_sw = spake2p_selftest(env->ec_sw);
  env->selftest_hw = env->ec_hw ? spake2p_selftest(env->ec_hw) : 99;
  uint8_t ws[80], salt[] = "OSDP-SC3-PAIR";
  env->pbkdf2_iterations = 1000;
  uint32_t c0 = pair_cycles();
  pair_pbkdf2_sha256((const uint8_t *)PAIR_REC_CODE, strlen(PAIR_REC_CODE), salt, sizeof salt - 1, env->pbkdf2_iterations, ws, 80);
  env->pbkdf2_cycles = pair_cycles() - c0;
  /* L = w1*G, with a stand-in w1 (the timing is what matters here) */
  uint8_t w1[32], L[64]; memcpy(w1, ws + 40, 32); w1[0] &= 0x7f; w1[31] |= 1;
  const pair_ec *ec = env->ec_hw ? env->ec_hw : env->ec_sw;
  c0 = pair_cycles(); ec->mul(L, w1, PAIR_P256_G); env->l_cycles = pair_cycles() - c0;
  memset(ws, 0, sizeof ws); memset(w1, 0, sizeof w1);
}
