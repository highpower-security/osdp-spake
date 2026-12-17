/* SKETCH ONLY: illustrative, not compiled or tested. See docs/PAIRING.md, section 9 (known limits). */
#include "mbedtls/ccm.h"

#define SC3_DUPLICATE 1

typedef struct {
    mbedtls_ccm_context ccm_tx, ccm_rx;   /* one AES-256 key per direction */
    uint32_t sid_tx, sid_rx;              /* direction + session id */
    uint64_t ctr_tx;                      /* next counter to send */
    uint64_t ctr_rx;                      /* next counter expected */
    uint8_t last_tag[8];                  /* tag of the last good packet, to recognize a retry of it */
} sc3_session;

/* session_no: a counter kept in flash and incremented BEFORE every open, so that even if a weak random source
   repeats RndA and RndB, the session key (and so the nonce space) is new. key_version: which base key. */
int sc3_open(sc3_session *s, const uint8_t Kshared[32],
             const uint8_t rndA[16], const uint8_t rndB[16], int is_reader,
             uint32_t session_no, uint32_t key_version)
{
    uint8_t info[11 + 32 + 8], okm[64];
    int rc;
    memcpy(info, "SC3 session", 11);
    memcpy(info + 11, rndA, 16); memcpy(info + 27, rndB, 16);
    for (int i = 0; i < 4; i++) { info[43 + i] = (uint8_t)(session_no >> (8 * i)); info[47 + i] = (uint8_t)(key_version >> (8 * i)); }
    if (hkdf_expand(Kshared, info, sizeof info, okm, 64)) return -1;   /* okm[0..31] controller->reader, [32..63] back */
    mbedtls_ccm_init(&s->ccm_tx); mbedtls_ccm_init(&s->ccm_rx);
    rc = mbedtls_ccm_setkey(&s->ccm_tx, MBEDTLS_CIPHER_ID_AES, okm + (is_reader ? 32 : 0), 256);
    if (rc == 0) rc = mbedtls_ccm_setkey(&s->ccm_rx, MBEDTLS_CIPHER_ID_AES, okm + (is_reader ? 0 : 32), 256);
    s->sid_tx = is_reader ? 2 : 1; s->sid_rx = is_reader ? 1 : 2;
    s->ctr_tx = s->ctr_rx = 0; memset(s->last_tag, 0, sizeof s->last_tag);
    secure_zero(okm, sizeof okm);
    return rc;
}

void sc3_close(sc3_session *s)
{
    mbedtls_ccm_free(&s->ccm_tx); mbedtls_ccm_free(&s->ccm_rx);
    secure_zero(s, sizeof *s);
}

static void make_nonce(uint8_t n[12], uint32_t sid, uint64_t ctr)
{   /* fixed byte order, independent of the processor */
    for (int i = 0; i < 4; i++) n[i]     = (uint8_t)(sid >> (8 * i));
    for (int i = 0; i < 8; i++) n[4 + i] = (uint8_t)(ctr >> (8 * i));
}

/* Seal a packet body. The OSDP header is authenticated only. The low 2 bytes of the
   counter go into the packet (ctr_lo). A retry resends the same bytes: do not seal again. */
int sc3_seal(sc3_session *s, const uint8_t *hdr, size_t hl,
             const uint8_t *pt, size_t n, uint8_t *ct, uint8_t tag[8], uint8_t ctr_lo[2])
{
    uint8_t nonce[12];
    uint64_t c = s->ctr_tx++;
    ctr_lo[0] = (uint8_t)c; ctr_lo[1] = (uint8_t)(c >> 8);
    make_nonce(nonce, s->sid_tx, c);
    return mbedtls_ccm_encrypt_and_tag(&s->ccm_tx, n, nonce, 12, hdr, hl, pt, ct, tag, 8);
}

/* Open a packet: rebuild the full counter from its low 2 bytes. */
int sc3_open_pkt(sc3_session *s, const uint8_t *hdr, size_t hl, const uint8_t ctr_lo[2],
                 const uint8_t *ct, size_t n, const uint8_t tag[8], uint8_t *pt)
{
    uint8_t nonce[12];
    uint16_t lo = (uint16_t)(ctr_lo[0] | (ctr_lo[1] << 8));
    /* A retry of the last good packet: same low counter bits and the same tag. Nothing here is trusted yet
       (the tag was not verified): the caller must also compare the whole frame with its stored copy before
       it resends its cached reply, which shows an eavesdropper nothing it has not already seen. */
    if (s->ctr_rx > 0 && lo == (uint16_t)(s->ctr_rx - 1) && memcmp(tag, s->last_tag, 8) == 0)
        return SC3_DUPLICATE;
    uint64_t c = (s->ctr_rx & ~(uint64_t)0xFFFF) | lo;
    if (c < s->ctr_rx) c += 0x10000;                     /* the 16-bit value wrapped */
    make_nonce(nonce, s->sid_rx, c);
    int rc = mbedtls_ccm_auth_decrypt(&s->ccm_rx, n, nonce, 12, hdr, hl, ct, pt, tag, 8);
    if (rc == 0) { s->ctr_rx = c + 1; memcpy(s->last_tag, tag, 8); }   /* advance only on a good packet */
    return rc;
}
