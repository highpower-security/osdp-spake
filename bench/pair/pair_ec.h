/*
 * Curve back ends for the pairing benchmark: P-256 point arithmetic, software (Mbed TLS 3.6.2's ECP)
 * or hardware (the STM32H573's PKA). Points are raw affine x||y, 64 bytes, big-endian; scalars are
 * 32 bytes big-endian, 0 < k < n.
 */
#ifndef PAIR_EC_H
#define PAIR_EC_H
#include <stdint.h>
#include <stddef.h>

typedef struct {
  const char *name;
  /* 1 if the point is on the curve (and not the point at infinity) */
  int (*on_curve)(const uint8_t pt[64]);
  /* out = k*P; 0 on success */
  int (*mul)(uint8_t out[64], const uint8_t k[32], const uint8_t P[64]);
  /* out = k1*P1 + k2*P2; 0 on success (fails if the result is the point at infinity) */
  int (*muladd)(uint8_t out[64], const uint8_t k1[32], const uint8_t P1[64], const uint8_t k2[32], const uint8_t P2[64]);
} pair_ec;

extern const pair_ec pair_ec_sw;     /* ec_sw.c  */
extern const pair_ec pair_ec_hw;     /* ec_hw.c (board only) */

/* Random bytes from the board's RNG (or the OS in the native build); 0 on success. */
int pair_random(uint8_t *out, size_t n);

/* P-256 constants, big-endian */
extern const uint8_t PAIR_P256_N[32];       /* group order */
extern const uint8_t PAIR_P256_G[64];       /* base point */
#endif
