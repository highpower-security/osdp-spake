/* NIST P-256 curve parameters for the STM32H5 PKA HAL (see prime256v1.c). */
#ifndef PRIME256V1_H
#define PRIME256V1_H
#include <stdint.h>
extern const uint8_t prime256v1_Prime[32], prime256v1_absA[32], prime256v1_B[32];
extern const uint8_t prime256v1_GeneratorX[32], prime256v1_GeneratorY[32], prime256v1_Order[32];
extern const uint32_t prime256v1_Prime_len, prime256v1_Order_len, prime256v1_A_sign;
#endif
