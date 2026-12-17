/*
 * SPAKE2+ (RFC 9383), P-256 / SHA-256 / HKDF-SHA256 / HMAC-SHA256: the verifier's side, which is the
 * reader's (the OSDP PD). Optionally combined with ML-KEM-768 (the reader encapsulates to the
 * controller's key) into a hybrid key; see spake2p.c for the hybrid key schedule.
 *
 * The reader stores only the registration record: w0 and L = w1*G. w1 and the setup code itself
 * never reach the reader.
 */
#ifndef SPAKE2P_H
#define SPAKE2P_H
#include <stdint.h>
#include <stddef.h>
#include "pair_ec.h"

#define SPAKE2P_PT   65          /* uncompressed SEC1 point, as RFC 9383's transcript uses */
#define MLKEM768_EK  1184
#define MLKEM768_CT  1088

typedef struct {
  const uint8_t *context; size_t context_len;
  const uint8_t *id_prover; size_t id_prover_len;
  const uint8_t *id_verifier; size_t id_verifier_len;
  uint8_t w0[32];
  uint8_t L[64];                 /* raw x||y */
} spake2p_record;

/* Cycle counts of each step, filled by spake2p_verifier_respond (0 where a step did not run). */
typedef struct {
  uint32_t check_x, share_y, t_point, z_point, v_point, transcript, kem_encaps, keys, total;
} spake2p_timing;

typedef struct {
  uint8_t shareV[SPAKE2P_PT];
  uint8_t confirmV[32];
  uint8_t expect_confirmP[32];
  uint8_t k_shared[32];
  uint8_t kem_ct[MLKEM768_CT];   /* when hybrid */
} spake2p_result;

/* Hooks: a cycle counter (may return 0) and ML-KEM-768 encapsulation (mlkem-native). */
uint32_t pair_cycles(void);
int pair_mlkem768_enc(uint8_t ct[MLKEM768_CT], uint8_t ss[32], const uint8_t ek[MLKEM768_EK]);

/*
 * The verifier's whole computation, given the prover's shareP (and, when hybrid, its ML-KEM public
 * key ek). y may be given (32 bytes) for test vectors, or NULL for a random one. 0 on success;
 * a negative value for a bad shareP or a failed step.
 */
int spake2p_verifier_respond(const pair_ec *ec, const spake2p_record *rec, const uint8_t shareP[SPAKE2P_PT],
                             const uint8_t *ek /* NULL: SPAKE2+ alone */, const uint8_t *y_fixed,
                             spake2p_result *out, spake2p_timing *t);

/* Constant-time compare of the prover's confirmP with the expected one: 1 if equal. */
int spake2p_check_confirmP(const spake2p_result *r, const uint8_t confirmP[32]);

/* HMAC-SHA256, HKDF-SHA256 and PBKDF2-HMAC-SHA256 (also used for the keypad-code timing). */
void pair_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[32]);
void pair_hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                      const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len);
void pair_pbkdf2_sha256(const uint8_t *pw, size_t pw_len, const uint8_t *salt, size_t salt_len,
                        uint32_t iterations, uint8_t *out, size_t out_len);

/* RFC 9383's P-256 test vector, run with the given back end: 0 if every value matches. */
int spake2p_selftest(const pair_ec *ec);
#endif
