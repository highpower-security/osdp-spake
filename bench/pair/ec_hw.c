/*
 * Hardware P-256 for the pairing benchmark: the STM32H573's PKA. k*P with ECC scalar multiplication,
 * k1*P1 + k2*P2 with the double-base ladder (one PKA operation), and the point check. The double-base
 * ladder is used here for its speed; whether ST hardens it against side channels for secret scalars
 * should be checked before a product relies on it (ECC scalar multiplication is the hardened one).
 */
#include <string.h>
#include "stm32h5xx_hal.h"
#include "pair_ec.h"
#include "prime256v1.h"

PKA_HandleTypeDef pair_hpka;
static uint32_t mont_r2[8];
static int ready;

int pair_ec_hw_init(void)
{
  __HAL_RCC_PKA_CLK_ENABLE();
  pair_hpka.Instance = PKA;
  if (HAL_PKA_Init(&pair_hpka) != HAL_OK) return -1;
  PKA_MontgomeryParamInTypeDef mp = { prime256v1_Prime_len, prime256v1_Prime };
  if (HAL_PKA_MontgomeryParam(&pair_hpka, &mp, 1000) != HAL_OK) return -2;
  HAL_PKA_MontgomeryParam_GetResult(&pair_hpka, mont_r2);
  ready = 1;
  return 0;
}

static int hw_on_curve(const uint8_t pt[64])
{
  PKA_PointCheckInTypeDef in = {0};
  in.modulusSize = prime256v1_Prime_len; in.coefSign = prime256v1_A_sign; in.coefA = prime256v1_absA;
  in.coefB = prime256v1_B; in.modulus = prime256v1_Prime; in.pointX = pt; in.pointY = pt + 32; in.pMontgomeryParam = mont_r2;
  return ready && HAL_PKA_PointCheck(&pair_hpka, &in, 1000) == HAL_OK && HAL_PKA_PointCheck_IsOnCurve(&pair_hpka);
}

static int hw_mul(uint8_t out[64], const uint8_t k[32], const uint8_t P[64])
{
  PKA_ECCMulInTypeDef in = {0}; PKA_ECCMulOutTypeDef o = { out, out + 32 };
  in.scalarMulSize = prime256v1_Order_len; in.modulusSize = prime256v1_Prime_len;
  in.coefSign = prime256v1_A_sign; in.coefA = prime256v1_absA; in.coefB = prime256v1_B; in.modulus = prime256v1_Prime;
  in.pointX = P; in.pointY = P + 32; in.scalarMul = k; in.primeOrder = prime256v1_Order;
  if (!ready || HAL_PKA_ECCMul(&pair_hpka, &in, 1000) != HAL_OK) return -1;
  HAL_PKA_ECCMul_GetResult(&pair_hpka, &o);
  return 0;
}

static int hw_muladd(uint8_t out[64], const uint8_t k1[32], const uint8_t P1[64], const uint8_t k2[32], const uint8_t P2[64])
{
  static const uint8_t one[32] = { [31] = 1 };
  PKA_ECCDoubleBaseLadderInTypeDef in = {0}; PKA_ECCDoubleBaseLadderOutTypeDef o = { out, out + 32 };
  in.primeOrderSize = prime256v1_Order_len; in.modulusSize = prime256v1_Prime_len;
  in.coefSign = prime256v1_A_sign; in.coefA = prime256v1_absA; in.modulus = prime256v1_Prime;
  in.integerK = k1; in.integerM = k2;
  in.basePointX1 = P1; in.basePointY1 = P1 + 32; in.basePointZ1 = one;
  in.basePointX2 = P2; in.basePointY2 = P2 + 32; in.basePointZ2 = one;
  if (!ready || HAL_PKA_ECCDoubleBaseLadder(&pair_hpka, &in, 1000) != HAL_OK) return -1;
  HAL_PKA_ECCDoubleBaseLadder_GetResult(&pair_hpka, &o);
  return hw_on_curve(out) ? 0 : -2;          /* a result at infinity comes back as no valid point */
}

const pair_ec pair_ec_hw = { "hardware (STM32H573 PKA)", hw_on_curve, hw_mul, hw_muladd };
