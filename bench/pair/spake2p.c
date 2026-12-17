/*
 * SPAKE2+ verifier (RFC 9383, P-256 / SHA-256 / HKDF-SHA256 / HMAC-SHA256) and the hybrid with
 * ML-KEM-768, for the 9600-baud pairing benchmark. Test code for measurement: it follows the RFC
 * exactly and is checked against the RFC's test vector, but it is not a product implementation.
 *
 * Verifier (the reader), given shareP = X from the prover (the controller):
 *   check X is on the curve
 *   y random, Y = y*G + w0*N                       (shareV)
 *   T = X - w0*M,  Z = y*T,  V = y*L                (cofactor h = 1 for P-256)
 *   TT = transcript(Context, idProver, idVerifier, M, N, X, Y, Z, V, w0)   (8-byte LE lengths)
 *   K_main = SHA-256(TT)
 *   SPAKE2+ alone:  K_confirmP || K_confirmV = HKDF(nil, K_main, "ConfirmationKeys"),
 *                   K_shared = HKDF(nil, K_main, "SharedKey")
 *   hybrid:         ct, ss = ML-KEM-768.Encaps(ek)
 *                   PRK = HMAC-SHA256(key = "OSDP-PAIR extract v0", K_main || ss)   (HKDF-Extract)
 *                   K_confirmP || K_confirmV || K_shared
 *                       = HKDF-Expand(PRK, "OSDP-PAIR SPAKE2+ ML-KEM-768 v0" || SHA-256(ek || ct), 96)
 *   confirmV = HMAC(K_confirmV, X); expected confirmP = HMAC(K_confirmP, Y)
 *
 * The hybrid key schedule is this benchmark's own (no standard for a hybrid PAKE exists yet): it makes
 * every key depend on both K_main and the ML-KEM secret, and binds ek and ct, so a recorded pairing
 * stays secret unless ML-KEM is broken too, and swapping ek or ct makes the confirmations fail.
 */
#include <string.h>
#include "spake2p.h"
#include "spake2p_vectors.h"
#include "mbedtls/sha256.h"
#include "mbedtls/platform_util.h"
#define zeroize(p, n) mbedtls_platform_zeroize((p), (n))   /* memset that the compiler may not remove */

const uint8_t PAIR_P256_N[32] = {
  0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
  0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51 };
const uint8_t PAIR_P256_G[64] = {
  0x6b,0x17,0xd1,0xf2,0xe1,0x2c,0x42,0x47,0xf8,0xbc,0xe6,0xe5,0x63,0xa4,0x40,0xf2,
  0x77,0x03,0x7d,0x81,0x2d,0xeb,0x33,0xa0,0xf4,0xa1,0x39,0x45,0xd8,0x98,0xc2,0x96,
  0x4f,0xe3,0x42,0xe2,0xfe,0x1a,0x7f,0x9b,0x8e,0xe7,0xeb,0x4a,0x7c,0x0f,0x9e,0x16,
  0x2b,0xce,0x33,0x57,0x6b,0x31,0x5e,0xce,0xcb,0xb6,0x40,0x68,0x37,0xbf,0x51,0xf5 };
/* RFC 9383 section 4: M and N for P-256, uncompressed */
static const uint8_t SP_M[64] = {
  0x88,0x6e,0x2f,0x97,0xac,0xe4,0x6e,0x55,0xba,0x9d,0xd7,0x24,0x25,0x79,0xf2,0x99,
  0x3b,0x64,0xe1,0x6e,0xf3,0xdc,0xab,0x95,0xaf,0xd4,0x97,0x33,0x3d,0x8f,0xa1,0x2f,
  0x5f,0xf3,0x55,0x16,0x3e,0x43,0xce,0x22,0x4e,0x0b,0x0e,0x65,0xff,0x02,0xac,0x8e,
  0x5c,0x7b,0xe0,0x94,0x19,0xc7,0x85,0xe0,0xca,0x54,0x7d,0x55,0xa1,0x2e,0x2d,0x20 };
static const uint8_t SP_N[64] = {
  0xd8,0xbb,0xd6,0xc6,0x39,0xc6,0x29,0x37,0xb0,0x4d,0x99,0x7f,0x38,0xc3,0x77,0x07,
  0x19,0xc6,0x29,0xd7,0x01,0x4d,0x49,0xa2,0x4b,0x4f,0x98,0xba,0xa1,0x29,0x2b,0x49,
  0x07,0xd6,0x0a,0xa6,0xbf,0xad,0xe4,0x50,0x08,0xa6,0x36,0x33,0x7f,0x51,0x68,0xc6,
  0x4d,0x9b,0xd3,0x60,0x34,0x80,0x8c,0xd5,0x64,0x49,0x0b,0x1e,0x65,0x6e,0xdb,0xe7 };
static const char HYBRID_LABEL[] = "OSDP-PAIR SPAKE2+ ML-KEM-768 v0";
static const char HYBRID_SALT[] = "OSDP-PAIR extract v0";

/* ---- SHA-256, HMAC, HKDF, PBKDF2 (Mbed TLS's SHA-256 underneath) ---- */
void pair_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[32])
{
  uint8_t k[64] = {0}, pad[64], inner[32];
  if (key_len > 64) mbedtls_sha256(key, key_len, k, 0); else memcpy(k, key, key_len);
  mbedtls_sha256_context c;
  for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
  mbedtls_sha256_init(&c); mbedtls_sha256_starts(&c, 0); mbedtls_sha256_update(&c, pad, 64);
  mbedtls_sha256_update(&c, msg, msg_len); mbedtls_sha256_finish(&c, inner);
  for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
  mbedtls_sha256_starts(&c, 0); mbedtls_sha256_update(&c, pad, 64);
  mbedtls_sha256_update(&c, inner, 32); mbedtls_sha256_finish(&c, out); mbedtls_sha256_free(&c);
  zeroize(k, sizeof k); zeroize(inner, sizeof inner); zeroize(pad, sizeof pad);
}

#define HKDF_INFO_MAX 128
static int hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len)
{
  uint8_t t[32], buf[32 + HKDF_INFO_MAX + 1]; size_t tl = 0; uint8_t i = 1;
  if (info_len > HKDF_INFO_MAX || out_len > 255 * 32) return -1;
  while (out_len) {
    size_t n = 0;
    memcpy(buf, t, tl); n += tl;
    memcpy(buf + n, info, info_len); n += info_len;
    buf[n++] = i++;
    pair_hmac_sha256(prk, 32, buf, n, t); tl = 32;
    size_t c = out_len < 32 ? out_len : 32;
    memcpy(out, t, c); out += c; out_len -= c;
  }
  zeroize(t, sizeof t); zeroize(buf, sizeof buf);
  return 0;
}

int pair_hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                      const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len)
{
  static const uint8_t zero[32];
  uint8_t prk[32];
  if (!salt) { salt = zero; salt_len = 32; }
  pair_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
  int e = hkdf_expand(prk, info, info_len, out, out_len);
  zeroize(prk, sizeof prk);
  return e;
}

int pair_pbkdf2_sha256(const uint8_t *pw, size_t pw_len, const uint8_t *salt, size_t salt_len,
                        uint32_t iterations, uint8_t *out, size_t out_len)
{
  uint8_t u[32], t[32], s[64 + 4];
  if (salt_len > 64 || iterations < 1) return -1;
  for (uint32_t block = 1; out_len; block++) {
    memcpy(s, salt, salt_len);
    s[salt_len] = (uint8_t)(block >> 24); s[salt_len + 1] = (uint8_t)(block >> 16);
    s[salt_len + 2] = (uint8_t)(block >> 8); s[salt_len + 3] = (uint8_t)block;
    pair_hmac_sha256(pw, pw_len, s, salt_len + 4, u); memcpy(t, u, 32);
    for (uint32_t i = 1; i < iterations; i++) { pair_hmac_sha256(pw, pw_len, u, 32, u); for (int j = 0; j < 32; j++) t[j] ^= u[j]; }
    size_t c = out_len < 32 ? out_len : 32;
    memcpy(out, t, c); out += c; out_len -= c;
  }
  zeroize(u, sizeof u); zeroize(t, sizeof t);
  return 0;
}

/* ---- scalars ---- */
static int scalar_ok(const uint8_t k[32])               /* 0 < k < n */
{
  int nz = 0; for (int i = 0; i < 32; i++) nz |= k[i];
  if (!nz) return 0;
  for (int i = 0; i < 32; i++) { if (k[i] < PAIR_P256_N[i]) return 1; if (k[i] > PAIR_P256_N[i]) return 0; }
  return 0;
}
static void neg_scalar(uint8_t out[32], const uint8_t k[32])   /* n - k, for 0 < k < n */
{
  int borrow = 0;
  for (int i = 31; i >= 0; i--) { int d = PAIR_P256_N[i] - k[i] - borrow; borrow = d < 0; out[i] = (uint8_t)(d + (borrow ? 256 : 0)); }
}
static int random_scalar(uint8_t k[32])
{
  for (int tries = 0; tries < 64; tries++) { if (pair_random(k, 32)) return -1; if (scalar_ok(k)) return 0; }
  return -1;
}

/* ---- transcript ---- */
static void lp(mbedtls_sha256_context *c, const uint8_t *b, size_t n)
{
  uint8_t len[8] = {0}; for (int i = 0; i < 8; i++) len[i] = (uint8_t)((uint64_t)n >> (8 * i));
  mbedtls_sha256_update(c, len, 8); if (n) mbedtls_sha256_update(c, b, n);
}
static void lp_point(mbedtls_sha256_context *c, const uint8_t raw[64])
{
  uint8_t len[8] = {65, 0, 0, 0, 0, 0, 0, 0}, pfx = 0x04;
  mbedtls_sha256_update(c, len, 8); mbedtls_sha256_update(c, &pfx, 1); mbedtls_sha256_update(c, raw, 64);
}

/* The verifier's work in steps, so a reader can answer osdp_BUSY between them. Everything a step needs is kept in the work struct as plain
   bytes (the P-256 back ends take and return raw points), so the struct can sit anywhere, on the stack or static. */
static void work_wipe(spake2p_work *w)
{
  zeroize(w->y, sizeof w->y); zeroize(w->negw0, sizeof w->negw0); zeroize(w->Y, sizeof w->Y); zeroize(w->T, sizeof w->T);
  zeroize(w->Z, sizeof w->Z); zeroize(w->V, sizeof w->V); zeroize(w->k_main, sizeof w->k_main); zeroize(w->ss, sizeof w->ss);
}

int spake2p_verifier_begin(spake2p_work *w, const pair_ec *ec, const spake2p_record *rec, const uint8_t shareP[SPAKE2P_PT],
                           const uint8_t *ek, const uint8_t *y_fixed, spake2p_result *out, spake2p_timing *t)
{
  memset(w, 0, sizeof *w); memset(t, 0, sizeof *t);
  w->ec = ec; w->rec = *rec; w->shareP = shareP; w->ek = ek; w->out = out; w->t = t;
  if (y_fixed) { memcpy(w->y, y_fixed, 32); w->has_y = 1; }
  return 0;
}

int spake2p_verifier_step(spake2p_work *w)
{
  static const uint8_t one[32] = { [31] = 1 };
  const spake2p_record *rec = &w->rec; const pair_ec *ec = w->ec; spake2p_timing *t = w->t; spake2p_result *out = w->out;
  uint8_t keys[96], prk[32], ikm[64];
  int rc = 0, more = 1;
  uint32_t s = pair_cycles(), c;
  switch (w->step) {
  case 0:                                                   /* shareP must be a point on the curve; pick y */
    if (w->shareP[0] != 0x04 || !ec->on_curve(w->shareP + 1)) { rc = -1; break; }
    t->check_x = pair_cycles() - s;
    if (!w->has_y && random_scalar(w->y)) { rc = -2; break; }
    if (!scalar_ok(rec->w0)) { rc = -3; break; }
    break;
  case 1:                                                   /* Y = y*G + w0*N */
    if (ec->muladd(w->Y, w->y, PAIR_P256_G, rec->w0, SP_N)) rc = -4;
    t->share_y = pair_cycles() - s; break;
  case 2:                                                   /* T = X - w0*M */
    neg_scalar(w->negw0, rec->w0);
    if (ec->muladd(w->T, one, w->shareP + 1, w->negw0, SP_M)) rc = -5;
    t->t_point = pair_cycles() - s; break;
  case 3:                                                   /* Z = y*T */
    if (ec->mul(w->Z, w->y, w->T)) rc = -6;
    t->z_point = pair_cycles() - s; break;
  case 4:                                                   /* V = y*L */
    if (ec->mul(w->V, w->y, rec->L)) rc = -7;
    t->v_point = pair_cycles() - s; break;
  case 5: {                                                 /* K_main = Hash(TT) */
    mbedtls_sha256_context h; mbedtls_sha256_init(&h); mbedtls_sha256_starts(&h, 0);
    lp(&h, rec->context, rec->context_len); lp(&h, rec->id_prover, rec->id_prover_len); lp(&h, rec->id_verifier, rec->id_verifier_len);
    lp_point(&h, SP_M); lp_point(&h, SP_N); lp_point(&h, w->shareP + 1); lp_point(&h, w->Y); lp_point(&h, w->Z); lp_point(&h, w->V);
    lp(&h, rec->w0, 32);
    mbedtls_sha256_finish(&h, w->k_main); mbedtls_sha256_free(&h);
    out->shareV[0] = 0x04; memcpy(out->shareV + 1, w->Y, 64);
    t->transcript = pair_cycles() - s;
    if (!w->ek) w->step++;                                  /* SPAKE2+ alone: no ML-KEM step */
    break; }
  case 6:                                                   /* ML-KEM-768 encapsulation */
    if (pair_mlkem768_enc(out->kem_ct, w->ss, w->ek)) rc = -8;
    t->kem_encaps = pair_cycles() - s; break;
  case 7: {                                                 /* keys and confirmation tags */
    if (w->ek) {
      uint8_t info[sizeof HYBRID_LABEL - 1 + 32], th[32];
      mbedtls_sha256_context x; mbedtls_sha256_init(&x); mbedtls_sha256_starts(&x, 0);
      mbedtls_sha256_update(&x, w->ek, MLKEM768_EK); mbedtls_sha256_update(&x, out->kem_ct, MLKEM768_CT);
      mbedtls_sha256_finish(&x, th); mbedtls_sha256_free(&x);
      memcpy(info, HYBRID_LABEL, sizeof HYBRID_LABEL - 1); memcpy(info + sizeof HYBRID_LABEL - 1, th, 32);
      memcpy(ikm, w->k_main, 32); memcpy(ikm + 32, w->ss, 32);
      pair_hmac_sha256((const uint8_t *)HYBRID_SALT, sizeof HYBRID_SALT - 1, ikm, 64, prk);   /* HKDF-Extract(salt = label, ikm = K_main || ss) */
      if (hkdf_expand(prk, info, sizeof info, keys, 96)) { rc = -9; break; }
    } else {
      if (pair_hkdf_sha256(NULL, 0, w->k_main, 32, (const uint8_t *)"ConfirmationKeys", 16, keys, 64)) { rc = -9; break; }
      if (pair_hkdf_sha256(NULL, 0, w->k_main, 32, (const uint8_t *)"SharedKey", 9, keys + 64, 32)) { rc = -9; break; }
    }
    pair_hmac_sha256(keys + 32, 32, w->shareP, SPAKE2P_PT, out->confirmV);          /* confirmV = MAC(K_confirmV, shareP) */
    pair_hmac_sha256(keys, 32, out->shareV, SPAKE2P_PT, out->expect_confirmP);      /* expected MAC(K_confirmP, shareV) */
    memcpy(out->k_shared, keys + 64, 32);
    t->keys = pair_cycles() - s; more = 0; break; }
  default: rc = -10; break;
  }
  c = pair_cycles(); t->total += c - s;
  w->step++;
  zeroize(keys, sizeof keys); zeroize(prk, sizeof prk); zeroize(ikm, sizeof ikm);
  if (rc || !more) { work_wipe(w); w->step = -1; }          /* every exit, success or not, wipes the working secrets */
  return rc ? rc : more;
}

int spake2p_verifier_respond(const pair_ec *ec, const spake2p_record *rec, const uint8_t shareP[SPAKE2P_PT],
                             const uint8_t *ek, const uint8_t *y_fixed, spake2p_result *out, spake2p_timing *t)
{
  spake2p_work w; int r = spake2p_verifier_begin(&w, ec, rec, shareP, ek, y_fixed, out, t);
  while (r == 0 || r == 1) { r = spake2p_verifier_step(&w); if (r == 0) break; }
  zeroize(&w, sizeof w);
  return r;
}

int spake2p_check_confirmP(const spake2p_result *r, const uint8_t confirmP[32])
{
  uint8_t d = 0; for (int i = 0; i < 32; i++) d |= r->expect_confirmP[i] ^ confirmP[i];
  return d == 0;
}

int spake2p_selftest(const pair_ec *ec)
{
  spake2p_record rec = {
    (const uint8_t *)TV_CONTEXT, sizeof TV_CONTEXT - 1, (const uint8_t *)TV_ID_PROVER, sizeof TV_ID_PROVER - 1,
    (const uint8_t *)TV_ID_VERIFIER, sizeof TV_ID_VERIFIER - 1, {0}, {0} };
  memcpy(rec.w0, TV_W0, 32); memcpy(rec.L, TV_L + 1, 64);
  static spake2p_result r; spake2p_timing t;
  int e = spake2p_verifier_respond(ec, &rec, TV_SHAREP, NULL, TV_Y, &r, &t);
  if (e) return e;
  if (memcmp(r.shareV, TV_SHAREV, 65)) return -20;
  if (memcmp(r.confirmV, TV_CONFIRMV, 32)) return -21;
  if (memcmp(r.expect_confirmP, TV_CONFIRMP, 32)) return -22;
  if (memcmp(r.k_shared, TV_K_SHARED, 32)) return -23;
  /* a damaged shareP must be refused */
  uint8_t bad[65]; memcpy(bad, TV_SHAREP, 65); bad[40] ^= 1;
  if (spake2p_verifier_respond(ec, &rec, bad, NULL, TV_Y, &r, &t) == 0) return -24;
  return 0;
}
