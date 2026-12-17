/* Mbed TLS 3.6.2 for the pairing benchmark: SHA-256 and P-256 point arithmetic only. */
#ifndef PAIR_MBEDTLS_CFG_H
#define PAIR_MBEDTLS_CFG_H
#define MBEDTLS_SHA256_C
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM
#if defined(PAIR_M0)
/* Cortex-M0 build: Mbed TLS's Thumb-1 multiply-accumulate assembly (bn_mul.h), as an M0 product would use. */
#define MBEDTLS_HAVE_ASM
#endif
#endif
