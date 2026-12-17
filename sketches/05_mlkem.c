/* SKETCH ONLY: illustrative, not compiled or tested. See docs/PAIRING.md, section 9 (known limits). */
#include "mlkem_native.h"   /* mlkem-native, ML-KEM-768 */

#define MLKEM768_EK 1184
#define MLKEM768_CT 1088

/* Reader side. Returns 0 on success; fails if ek is not a valid public key. */
int pair_mlkem768_enc(uint8_t ct[MLKEM768_CT], uint8_t ss[32], const uint8_t ek[MLKEM768_EK])
{
    return crypto_kem_enc(ct, ss, ek);      /* mlkem-native's API; includes the ek check */
}

/* Controller side (a PC or server, so dk is not a problem there). */
int controller_kem(uint8_t ek[MLKEM768_EK], uint8_t dk[2400])
{
    return crypto_kem_keypair(ek, dk);
}
int controller_kem_open(uint8_t ss[32], const uint8_t ct[MLKEM768_CT], const uint8_t dk[2400])
{
    return crypto_kem_dec(ss, ct, dk);
}
