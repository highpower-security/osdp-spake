/* SKETCH ONLY: illustrative, not compiled or tested. See docs/PAIRING.md, section 9 (known limits). */
/* Reader (SPAKE2+ verifier). API as in pair/spake2p.h of the benchmark firmware. */
static const char CTX[] = "OSDP-PAIR v0 hybrid";   /* the mode is part of the SPAKE2+ context */
/* id_prover: the controller's name; id_verifier: this reader's identity from osdp_ID (vendor code, model, serial number),
   so a registration record only works for the reader it was made for. */
static spake2p_result out;                           /* kept from message 1 until message 3 (or a reject) */

int on_message1(const uint8_t shareP[65], const uint8_t *ek /* 1184 B, or NULL */)
{
    if (ek == NULL) return PAIR_REJECT;               /* this design never pairs without ML-KEM */
    if (!flash_begin_attempt()) return PAIR_LOCKED;   /* counts the attempt NOW, in flash; refuses when locked out */

    spake2p_record rec = {
        .context = (const uint8_t *)CTX, .context_len = sizeof CTX - 1,
        .id_prover = id_p, .id_prover_len = id_p_len,
        .id_verifier = id_v, .id_verifier_len = id_v_len,
        /* w0[32] and L[64] are loaded from flash (the registration record) */
    };
    spake2p_timing t;

    int rc = spake2p_verifier_respond(ec, &rec, shareP, ek,
                                      NULL,            /* NULL = random y (a fixed y is for test vectors only) */
                                      &out, &t);
    if (rc != 0) { secure_zero(&out, sizeof out); return PAIR_REJECT; }   /* bad point or failed step; the attempt stays counted */

    /* Message 2 = out.shareV (Y) + out.kem_ct (ct). out.confirmV is NOT sent yet.
       Keep out.expect_confirmP and out.k_shared in RAM until message 3 arrives. */
    return send_message2(out.shareV, out.kem_ct);
}
