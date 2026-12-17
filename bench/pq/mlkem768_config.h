/* ML-KEM-768 build of mlkem-native for the benchmark: the same settings as the hybrid TLS group
 * (firmware/tls-hybrid/hpsp_mlkem768_config.h), with random bytes from the STM32 hardware RNG. */
#ifndef BENCH_MLKEM768_CONFIG_H
#define BENCH_MLKEM768_CONFIG_H
#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX bench_mlkem768
#define MLK_CONFIG_NO_ASM
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
#include "src/sys.h"
#define MLK_CONFIG_CUSTOM_ZEROIZE
static MLK_INLINE void mlk_zeroize(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
}
#define MLK_CONFIG_CUSTOM_RANDOMBYTES
int bench_random(uint8_t *out, size_t outlen);
static MLK_INLINE int mlk_randombytes(uint8_t *ptr, size_t len)
{
    return bench_random(ptr, len);
}
#endif
#endif
