/* The reader's computation for the hybrid pairing, on RFC 9383's test-vector record, with a real ML-KEM-768 key. */
#include <string.h>
#include "../spake2p.h"
#include "../spake2p_vectors.h"
int pair_selftest_hybrid(const pair_ec *ec, const uint8_t *ek, spake2p_timing *t, spake2p_result *out)
{
  spake2p_record rec = {
    (const uint8_t *)TV_CONTEXT, sizeof TV_CONTEXT - 1, (const uint8_t *)TV_ID_PROVER, sizeof TV_ID_PROVER - 1,
    (const uint8_t *)TV_ID_VERIFIER, sizeof TV_ID_VERIFIER - 1, {0}, {0} };
  memcpy(rec.w0, TV_W0, 32); memcpy(rec.L, TV_L + 1, 64);
  return spake2p_verifier_respond(ec, &rec, TV_SHAREP, ek, TV_Y, out, t);
}
