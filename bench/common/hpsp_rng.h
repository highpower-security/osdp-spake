/* Hardware RNG reads that survive the RNG's seed and clock errors (see hpsp_rng.c). */
#ifndef HPSP_RNG_H
#define HPSP_RNG_H
#include <stddef.h>
#include <stdint.h>
#include "stm32h5xx_hal.h"
extern volatile unsigned long hpsp_rng_errors;      /* reads the HAL refused */
extern volatile unsigned long hpsp_rng_recoveries;  /* recoveries run (each followed by a retry) */
extern volatile uint32_t hpsp_rng_last_sr;          /* RNG_SR at the last error, for the log */
int hpsp_rng_word(RNG_HandleTypeDef *h, uint32_t *w);
int hpsp_rng_fill(RNG_HandleTypeDef *h, void *out, size_t n);
#endif
