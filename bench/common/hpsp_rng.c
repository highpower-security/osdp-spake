/* Hardware RNG reads that survive the RNG's seed and clock errors.
 *
 * The RNG's health tests occasionally flag its noise source (a seed error, SR.SEIS/SECS). The hardware
 * is built to recover, but ST's STM32H5 HAL (HAL_RNG_GenerateRandomNumber) can then stay failed for good:
 *  - when SECS is seen while waiting for data, or seed-error recovery fails, it returns without
 *    __HAL_UNLOCK, so every later call answers HAL_BUSY;
 *  - when the RNG resets itself (SECS clears but SEIS stays set), nothing clears SEIS, so every later
 *    number is thrown away as a seed error.
 * In the six-hour soak one seed error came after about an hour (some 55,000 handshakes) and every
 * handshake after it failed with PSA_ERROR_INSUFFICIENT_ENTROPY until the board was reset.
 *
 * On any refused read this runs the reference manual's recovery (CONDRST pulse if SECS is still set),
 * clears SEIS and CEIS, puts the handle back to READY and unlocked, and reads again. A number read
 * during a seed error is never returned. Callers serialise access to the RNG themselves.
 *
 * Reported to ST: https://github.com/STMicroelectronics/stm32h5xx-hal-driver/issues/48 */
#include "hpsp_rng.h"
#include <string.h>

volatile unsigned long hpsp_rng_errors, hpsp_rng_recoveries;
volatile uint32_t hpsp_rng_last_sr;

static int recover(RNG_HandleTypeDef *h)
{
  RNG_TypeDef *r = h->Instance;
  hpsp_rng_last_sr = r->SR;
  if (r->SR & RNG_SR_SECS) {                         /* still in seed error: conditioning soft reset */
    SET_BIT(r->CR, RNG_CR_CONDRST);
    CLEAR_BIT(r->CR, RNG_CR_CONDRST);
    for (uint32_t n = 1000000; n && (r->CR & RNG_CR_CONDRST); n--) { }
    if ((r->CR & RNG_CR_CONDRST) || (r->SR & RNG_SR_SECS)) {
      __HAL_UNLOCK(h);
      return -1;
    }
  }
  CLEAR_BIT(r->SR, RNG_SR_SEIS | RNG_SR_CEIS);       /* rc_w0: writing 0 clears */
  h->ErrorCode = HAL_RNG_ERROR_NONE;
  h->State = HAL_RNG_STATE_READY;
  __HAL_UNLOCK(h);
  hpsp_rng_recoveries++;
  return 0;
}

int hpsp_rng_word(RNG_HandleTypeDef *h, uint32_t *w)
{
  for (int attempt = 0; attempt < 8; attempt++) {
    if (HAL_RNG_GenerateRandomNumber(h, w) == HAL_OK) return 0;
    hpsp_rng_errors++;
    if (recover(h) != 0) break;
  }
  return -1;
}

int hpsp_rng_fill(RNG_HandleTypeDef *h, void *out, size_t n)
{
  uint8_t *p = out;
  size_t rem = n;
  while (rem) {
    uint32_t w = 0;
    if (hpsp_rng_word(h, &w) != 0) {
      volatile uint8_t *v = out;
      for (size_t i = 0; i < n; i++) v[i] = 0;
      return -1;
    }
    size_t k = rem < 4 ? rem : 4;
    memcpy(p, &w, k);
    { volatile uint32_t *vw = &w; *vw = 0; }
    p += k; rem -= k;
  }
  return 0;
}
