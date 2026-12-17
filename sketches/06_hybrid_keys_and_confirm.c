/* SKETCH ONLY: illustrative, not compiled or tested. See docs/PAIRING.md, section 9 (known limits). */
/* HKDF-Expand (RFC 5869) from HMAC-SHA256; pair_hmac_sha256 is declared in spake2p.h. */
static void hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len,
                        uint8_t *okm, size_t okm_len)
{
    uint8_t t[32], msg[32 + 160 + 1];
    size_t tlen = 0;
    for (uint8_t i = 1; okm_len; i++) {
        memcpy(msg, t, tlen);
        memcpy(msg + tlen, info, info_len);
        msg[tlen + info_len] = i;
        pair_hmac_sha256(prk, 32, msg, tlen + info_len + 1, t);
        tlen = 32;
        size_t n = okm_len < 32 ? okm_len : 32;
        memcpy(okm, t, n); okm += n; okm_len -= n;
    }
}

void hybrid_keys(const uint8_t K_main[32], const uint8_t ss[32],
                 const uint8_t ek[1184], const uint8_t ct[1088],
                 uint8_t Kp[32], uint8_t Kv[32], uint8_t Kshared[32])
{
    static const char salt[]  = "OSDP-PAIR extract v0";
    static const char label[] = "OSDP-PAIR SPAKE2+ ML-KEM-768 v0";
    uint8_t ikm[64], prk[32], info[sizeof label - 1 + 32], okm[96];
    memcpy(ikm, K_main, 32); memcpy(ikm + 32, ss, 32);
    pair_hmac_sha256((const uint8_t *)salt, sizeof salt - 1, ikm, 64, prk);   /* HKDF-Extract, step 1 */
    memcpy(info, label, sizeof label - 1);
    sha256_2(info + sizeof label - 1, ek, 1184, ct, 1088);                     /* SHA-256(ek || ct) */
    hkdf_expand(prk, info, sizeof info, okm, 96);                              /* steps 2 and 3 */
    memcpy(Kp, okm, 32); memcpy(Kv, okm + 32, 32); memcpy(Kshared, okm + 64, 32);
    secure_zero(ikm, sizeof ikm); secure_zero(prk, sizeof prk); secure_zero(okm, sizeof okm);
}

/* Reader, on receiving message 3 (confirmP). The attempt was already counted in on_message1(). */
int on_message3(const uint8_t confirmP[32])
{
    if (!spake2p_check_confirmP(&out, confirmP))      /* constant-time compare */
        return PAIR_REJECT;                           /* the count stays; at the limit, pairing locks */
    send_message4(out.confirmV);                      /* the reader's tag goes out only now */
    flash_store_key(KEY_SC3_BASE, out.k_shared, key_version);   /* 256-bit base key, never sent */
    flash_clear_attempts();                           /* cleared only after a verified pairing */
    secure_zero(&out, sizeof out);
    return PAIR_OK;
}
