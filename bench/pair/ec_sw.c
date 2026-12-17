/*
 * Software P-256 for the pairing benchmark: Mbed TLS 3.6.2's ECP (bignum, NIST fast reduction,
 * no assembly beyond what Mbed TLS has). Secret scalars go through mbedtls_ecp_mul, which is
 * constant-flow and blinded with the RNG; the sums of two points use mbedtls_ecp_muladd with the
 * public scalars 1 and 1, so no secret goes through its variable-time path.
 */
#include <string.h>
#include "pair_ec.h"
#include "mbedtls/ecp.h"

static int rng(void *ctx, unsigned char *out, size_t n) { (void)ctx; return pair_random(out, n) ? -1 : 0; }

static mbedtls_ecp_group grp;
static int grp_ready;
static int group(void)
{
  if (!grp_ready) { mbedtls_ecp_group_init(&grp); if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1)) return -1; grp_ready = 1; }
  return 0;
}
static int load(mbedtls_ecp_point *p, const uint8_t raw[64])
{
  return mbedtls_mpi_read_binary(&p->MBEDTLS_PRIVATE(X), raw, 32) || mbedtls_mpi_read_binary(&p->MBEDTLS_PRIVATE(Y), raw + 32, 32)
      || mbedtls_mpi_lset(&p->MBEDTLS_PRIVATE(Z), 1);
}
static int store(uint8_t raw[64], const mbedtls_ecp_point *p)
{
  if (mbedtls_ecp_is_zero((mbedtls_ecp_point *)p)) return -1;
  return mbedtls_mpi_write_binary(&p->MBEDTLS_PRIVATE(X), raw, 32) || mbedtls_mpi_write_binary(&p->MBEDTLS_PRIVATE(Y), raw + 32, 32);
}

static int sw_on_curve(const uint8_t pt[64])
{
  mbedtls_ecp_point p; mbedtls_ecp_point_init(&p);
  int ok = !group() && !load(&p, pt) && mbedtls_ecp_check_pubkey(&grp, &p) == 0;
  mbedtls_ecp_point_free(&p);
  return ok;
}

static int sw_mul(uint8_t out[64], const uint8_t k[32], const uint8_t P[64])
{
  mbedtls_ecp_point p, r; mbedtls_mpi m; int e;
  mbedtls_ecp_point_init(&p); mbedtls_ecp_point_init(&r); mbedtls_mpi_init(&m);
  e = group() || load(&p, P) || mbedtls_mpi_read_binary(&m, k, 32) || mbedtls_ecp_mul(&grp, &r, &m, &p, rng, NULL) || store(out, &r);
  mbedtls_ecp_point_free(&p); mbedtls_ecp_point_free(&r); mbedtls_mpi_free(&m);
  return e ? -1 : 0;
}

/* the public scalar 1 (SPAKE2+'s T = X - w0*M adds X as it is): no point multiplication needed */
static int is_one(const uint8_t k[32]) { uint8_t d = k[31] ^ 1; for (int i = 0; i < 31; i++) d |= k[i]; return d == 0; }

static int sw_muladd(uint8_t out[64], const uint8_t k1[32], const uint8_t P1[64], const uint8_t k2[32], const uint8_t P2[64])
{
  uint8_t a[64], b[64];
  if (is_one(k1)) { if (!sw_on_curve(P1)) return -1; memcpy(a, P1, 64); } else if (sw_mul(a, k1, P1)) return -1;
  if (sw_mul(b, k2, P2)) return -1;
  mbedtls_ecp_point pa, pb, r; mbedtls_mpi one; int e;
  mbedtls_ecp_point_init(&pa); mbedtls_ecp_point_init(&pb); mbedtls_ecp_point_init(&r); mbedtls_mpi_init(&one);
  e = load(&pa, a) || load(&pb, b) || mbedtls_mpi_lset(&one, 1) || mbedtls_ecp_muladd(&grp, &r, &one, &pa, &one, &pb) || store(out, &r);
  mbedtls_ecp_point_free(&pa); mbedtls_ecp_point_free(&pb); mbedtls_ecp_point_free(&r); mbedtls_mpi_free(&one);
  memset(a, 0, sizeof a); memset(b, 0, sizeof b);
  return e ? -1 : 0;
}

const pair_ec pair_ec_sw = { "software (Mbed TLS 3.6.2)", sw_on_curve, sw_mul, sw_muladd };
