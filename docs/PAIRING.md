# SPAKE2+ with ML-KEM pairing for OSDP over RS-485

Dec 16, 2026 · Dan DeMerchant, Highpower Security Products

Pairing gives a new reader and its controller a shared 256-bit secret without sending any key over the bus, and the result stays safe if a quantum computer later breaks elliptic-curve math. The C code below is an illustrative sketch of how it could be implemented over OSDP on RS-485. Function names in the SPAKE2+ and framing sections follow the benchmark firmware in `bench/pair/`. The key schedule and the AES-256 channel are this document’s own design, not an adopted OSDP, IETF or SIA standard. Secure Channel 3 itself is still a committee proposal. Section 9 lists the known limits of this sketch.

## 1. What pairing does

Two mechanisms are combined.

- **SPAKE2+ (RFC 9383)** is a password-authenticated key exchange. Both sides know a short setup code, for example a number printed on the reader. The reader stores only a value derived from the code, never the code. A person recording the exchange cannot test code guesses against the recording with ordinary computers. A person in the middle gets one guess per attempt, and the reader can lock out after a few failures.
- **ML-KEM-768 (FIPS 203)** is a post-quantum key encapsulation method. The controller makes a one-time key pair. The reader uses the public half to wrap a fresh random secret that only the controller can unwrap.

Both secrets feed one key schedule, so an attacker has to break both. SPAKE2+ alone uses P-256. A future quantum computer could use a recorded SPAKE2+ exchange to test setup-code guesses offline. ML-KEM closes that gap for an exchange that is recorded now and attacked later. It does not protect against an attacker who already has a quantum computer and is active during the pairing itself (section 9). ML-KEM alone proves nothing about who is on the other end, so the setup code is still needed.

### The pairing at a glance

```mermaid
flowchart TD
    subgraph C["Controller (ACU)"]
        C0["Setup, off the bus<br/>code to w0, w1; ML-KEM keys"] --> C1["Send MSG1<br/>shareP and ML-KEM key"]
        C1 --> C2["Derive keys<br/>decapsulate, SPAKE2+, HKDF"]
        C2 --> C3["Send MSG3<br/>confirmP, 32 B"]
        C3 --> C4["Check confirmV<br/>mismatch: stop, no key"]
    end
    subgraph R["Reader"]
        R0["Provisioned<br/>holds only w0 and L"] --> R1["Check and count<br/>locked out? stop"]
        R1 --> R2["Compute, send MSG2<br/>shareV and ciphertext"]
        R2 --> R3["Check confirmP<br/>mismatch: one zero byte"]
        R3 --> R4["Send MSG4<br/>confirmV, 32 B"]
    end
    C1 -- "MSG1" --> R1
    R2 -- "MSG2" --> C2
    C3 -- "MSG3" --> R3
    R4 -- "MSG4" --> C4
    C4 --> K["Both sides hold K_shared<br/>AES-256-CCM secure channel starts"]
    R4 --> K
```

| Message | Direction | Contents | Size |
| --- | --- | --- | --- |
| MSG1 | Controller to reader | SPAKE2+ share and ML-KEM public key | 1,249 B |
| MSG2 | Reader to controller | SPAKE2+ share and ML-KEM ciphertext | 1,153 B |
| MSG3 | Controller to reader | `confirmP` | 32 B |
| MSG4 | Reader to controller | `confirmV`, sent only after `confirmP` verifies; otherwise one zero byte | 32 B |

Messages 1 and 2 are the key exchange: 2,402 of the 2,466 payload bytes, and where the reader does its math. Messages 3 and 4 are 32-byte checks. `confirmP` proves the controller knew the setup code, and `confirmV` proves the reader derived the same keys. Without them a wrong code would only show up later, as a channel that does not work.

## 2. Roles and what each side stores

| Role | OSDP device | SPAKE2+ | ML-KEM | Stored long term |
| --- | --- | --- | --- | --- |
| Reader | PD | verifier | encapsulates (no key generation, no decapsulation) | w0 (32 B) and L (64 B) only, about 100 B |
| Controller | ACU | prover | generates the key pair, decapsulates | the setup code or its derived w0 and w1 |

The setup code itself and w1 never reach the reader. The reader does not hold the code, but w0 is derived from it, so someone who steals a reader’s flash can try codes offline against w0 and L. A short code falls quickly, so each reader needs its own long code (section 9). The ML-KEM private key (2,400 B) exists only on the controller, for one pairing.

## 3. Step 1: carry the messages over RS-485

The pairing messages (up to 1.2 KB each) are larger than one OSDP packet, so they are cut into fragments. OSDP is controller-driven: the reader can only answer a poll. Each fragment is therefore one poll and one reply. The prototype carries fragments inside osdp\_MFG (command 0x80) and osdp\_MFGREP (reply 0x90) under a test vendor code. A real V3 would define its own commands.

An OSDP packet is: start byte 0x53, address, 2-byte length, control byte, command, data, then a 16-bit CRC. At 9,600 baud with 8N1 framing each byte takes 10 bit times, so the link carries at most 960 bytes per second, before polling gaps and turnaround.

```c
#define OSDP_SOM      0x53
#define CMD_MFG       0x80   /* controller -> reader */
#define REPLY_MFGREP  0x90   /* reader -> controller */
#define REPLY_BUSY    0x79   /* reader: still working, poll again */

/* CRC-16, polynomial 0x1021, initial value 0x1D0F (check against the OSDP spec) */
static uint16_t osdp_crc16(const uint8_t *p, size_t n)
{
    uint16_t c = 0x1D0F;
    while (n--) {
        c ^= (uint16_t)(*p++) << 8;
        for (int i = 0; i < 8; i++)
            c = (c & 0x8000) ? (uint16_t)((c << 1) ^ 0x1021) : (uint16_t)(c << 1);
    }
    return c;
}

/* Build one packet. Returns its length, or 0 if it does not fit in cap bytes.
   Clear-text only: no secure channel exists yet. */
size_t osdp_frame(uint8_t *out, size_t cap, uint8_t addr, uint8_t ctrl, uint8_t cmd,
                  const uint8_t *data, size_t n)
{
    size_t len = 5 + 1 + n + 2;          /* header + command + data + CRC */
    if (len > cap || len > 0xFFFF) return 0;
    out[0] = OSDP_SOM;
    out[1] = addr;
    out[2] = (uint8_t)len;               /* length, low byte first */
    out[3] = (uint8_t)(len >> 8);
    out[4] = ctrl | 0x04;                /* ctrl = sequence number (bits 0-1); bit 2 = CRC-16 */
    out[5] = cmd;
    if (n) memcpy(&out[6], data, n);
    uint16_t crc = osdp_crc16(out, 6 + n);
    out[6 + n] = (uint8_t)crc;
    out[7 + n] = (uint8_t)(crc >> 8);
    return len;
}
```

Each pairing message is split into pieces that fit the packet size the controller allows. Every fragment starts with a vendor code, a message type, a fragment index and a last-fragment flag. The receiver reassembles into a fixed buffer and discards the whole message on a bad index, a bad CRC or a timeout. This is the part where a retry rule matters on a shared bus: a failed fragment is resent on the next poll, and other readers keep being polled in between.

The packet size is not fixed. The reader reports its receive buffer in its capabilities (osdp\_PDCAP), and the figure can be as low as 128 bytes, so the 1,249-byte first message needs about 12 fragments. The reader’s own 1,153-byte message travels back the same way: the controller polls for fragment k and the reader answers with an osdp\_MFGREP fragment. A reader must also answer each poll within about 200 ms. While it is computing, it replies osdp\_BUSY (0x79) and does the work in slices between polls. The sketch below does not do this, but the test reader in `bench/pair/pd.c` does (section 11).

```c
#define FRAG_HDR_LEN 7
#define MAX_PKT      256
#define OSDP_OVERHEAD 8   /* SOM, address, length (2), control, command, CRC (2) */
#define BUSY_POLL_MAX 400 /* osdp_BUSY polls allowed per fragment: sized for the slowest reader's P-256 time */

/* Controller side: send one logical message as fragments, one per poll.
   Fragment header: vendor code (3), type (1), index (2, little-endian), last-fragment flag (1). */
int send_message(uint8_t addr, uint8_t type, const uint8_t *msg, size_t n, size_t max_data)
{
    uint8_t buf[MAX_PKT], body[MAX_PKT - OSDP_OVERHEAD];
    /* max_data = the reader's ReceiveBufferSize from osdp_PDCAP (a whole packet) minus OSDP_OVERHEAD */
    if (max_data > sizeof body || max_data <= FRAG_HDR_LEN + 1) return -1;
    size_t chunk = max_data - FRAG_HDR_LEN;                                  /* payload bytes per fragment */
    uint16_t idx = 0;
    for (size_t off = 0; off < n; off += chunk, idx++) {
        size_t m = (n - off < chunk) ? (n - off) : chunk;
        body[0] = 0xAA; body[1] = 0xBB; body[2] = 0xCC;      /* test vendor code */
        body[3] = type;
        body[4] = (uint8_t)idx; body[5] = (uint8_t)(idx >> 8);
        body[6] = (off + m >= n);                            /* last fragment */
        memcpy(body + FRAG_HDR_LEN, msg + off, m);
        uint8_t ctrl = next_seq();                           /* new sequence number for a new packet only */
        size_t len = osdp_frame(buf, sizeof buf, addr, ctrl, CMD_MFG, body, FRAG_HDR_LEN + m);
        if (len == 0) return -1;
        int tries = 0, busy = 0;
        for (;;) {
            uart_write(buf, len);                            /* a retry resends the same bytes and sequence number */
            int r = wait_reply(idx);                         /* REPLY_OK, REPLY_BUSY, or REPLY_BAD (timeout, bad CRC) */
            if (r == REPLY_OK) break;
            if (r == REPLY_BUSY) { if (++busy > BUSY_POLL_MAX) return -3; continue; }   /* working: poll again; not a retry */
            if (++tries > 3) return -2;                      /* give up; counts as a failed pairing */
        }
    }
    return 0;
}
```

## 4. Step 2: SPAKE2+ on P-256

One-time setup, off the bus: a tool turns the setup code into two 40-byte values with PBKDF2 and reduces each modulo the P-256 group order, giving w0 and w1. It computes L = w1·G, a point on the curve. The reader is loaded with w0 and L. The code and w1 stay with the controller.

The exchange then runs as follows.

1. The controller picks a random number x and sends the point X = x·G + w0·M (65 bytes). M and N are fixed public points from RFC 9383.
2. The reader first checks that X is a valid point on the curve and not the identity. It rejects X otherwise. It picks a random number y and computes Y = y·G + w0·N (65 bytes), then Z = y·(X − w0·M) and V = y·L.
3. Both sides hash the transcript with SHA-256: context, both identities, M, N, X, Y, Z, V and w0, each preceded by its length as an 8-byte little-endian number, as RFC 9383 specifies. If the setup codes match, both hash the same bytes and so get the same key. If they do not match, the keys differ and the later confirmation fails.

The reader does about five P-256 scalar multiplications: y·G, w0·N, w0·M, y·(X − w0·M) and y·L. Storing the two points w0·M and w0·N at provisioning (128 more bytes) removes two of them, which is an option, not something the benchmark firmware does.

Every pairing attempt gives an attacker one test of one code guess. The reader therefore writes the attempt to flash when it accepts message 1, and clears the count only after the controller’s tag has verified. An attempt that is abandoned, times out or loses power still counts. After a few counted failures the reader locks pairing for a set time or until a physical action such as a button press.

```c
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
```

Inside that call the reader’s math is, in outline:

```c
/* ec_mul(R, k, P): R = k*P; ec_add / ec_sub on points; all constant-time. */
if (!ec_point_valid(X)) return -1;           /* on curve, not infinity */
random_scalar(y);                            /* from a hardware or DRBG source */
ec_mul(Y, y, G);       ec_mul(T, w0, N);   ec_add(Y, Y, T);        /* shareV */
ec_mul(T, w0, M);      ec_sub(T, X, T);    ec_mul(Z, y, T);        /* Z = y*(X - w0*M) */
                                                                   /* ec_sub must reject the point at infinity (X = w0*M) */
ec_mul(V, y, L);                                                   /* V = y*L */
transcript_hash(K_main, ctx, id_p, id_v, M, N, X, Y, Z, V, w0);    /* SHA-256 */
```

## 5. Step 3: ML-KEM-768 rides along

The ML-KEM messages are added to the same two SPAKE2+ messages, so no extra round trips are needed.

1. The controller generates a fresh ML-KEM-768 key pair. The public key ek is 1,184 bytes. The private key dk is 2,400 bytes and never leaves the controller. The controller sends ek together with X in the first message (1,249 bytes).
2. The reader checks ek as FIPS 203 requires, then encapsulates: it draws a random message internally and outputs a ciphertext ct (1,088 bytes) and a 32-byte shared secret ss. It sends ct with Y in the second message.
3. The controller decapsulates ct with dk and gets the same ss. It then erases dk.

The reader therefore does one encapsulation only. It never generates a key pair and never decapsulates, and so never holds dk. That keeps the load on a small processor to the cheapest ML-KEM operation.

| Message | Direction | Contents | Payload |
| --- | --- | --- | --- |
| 1 | controller to reader | X (65 B) + ek (1,184 B) | 1,249 B |
| 2 | reader to controller | Y (65 B) + ct (1,088 B) | 1,153 B |
| 3 | controller to reader | confirmP (32 B) | 32 B |
| 4 | reader to controller | confirmV (32 B), sent only after confirmP verified | 32 B |

The four messages add up to 2,466 bytes of payload. The benchmark’s native test run showed the same figure.

An earlier version of the benchmark firmware sent the reader’s confirmation in message 2. It now uses the order above, which is safer (section 6) and moves the same 32 bytes to message 4, so the total does not change. The reader refuses to continue if message 1 arrives without ek, so a man in the middle cannot strip ML-KEM and force plain SPAKE2+. The mode is also part of the SPAKE2+ context string, so a downgrade would produce different keys and fail confirmation.

```c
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
```

## 6. Step 4: combine the secrets and confirm

The SPAKE2+ transcript hash gives K\_main. The ML-KEM secret ss is mixed in so that the final keys depend on both. This key schedule is this document’s own design and has not been reviewed by a standards body. Because it is not the RFC’s own key schedule, RFC 9383’s test vectors match only up to K\_main.

1. PRK = HKDF-Extract(salt = “OSDP-PAIR extract v0”, input = K\_main || ss). Extract keeps the result strong if either secret turns out to be weak.
2. Expand PRK with HKDF-Expand using the label “OSDP-PAIR SPAKE2+ ML-KEM-768 v0” followed by SHA-256(ek || ct). Binding the hash of ek and ct stops a substitution of either value. The mode is also in the SPAKE2+ context string.
3. The 96 output bytes are three keys: K\_confirmP, K\_confirmV and K\_shared.
4. The controller sends its tag first: confirmP = HMAC(K\_confirmP, Y). In RFC 9383 each tag covers the other side’s SPAKE2+ share. The reader checks it in constant time. Only if it verifies does the reader send confirmV = HMAC(K\_confirmV, X). A fake controller therefore gets no test value for its code guess from the reader.
5. If both tags check out, both sides hold the same K\_shared, which was never sent. If the setup codes differed, the tags fail, nothing is stored, and the failure stays counted.

```c
/* HKDF-Expand (RFC 5869) from HMAC-SHA256; pair_hmac_sha256 is declared in spake2p.h. */
static int hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len,
                       uint8_t *okm, size_t okm_len)
{
    uint8_t t[32], msg[32 + 160 + 1];
    size_t tlen = 0;
    if (info_len > 160 || okm_len > 255 * 32) return -1;
    for (uint8_t i = 1; okm_len; i++) {
        memcpy(msg, t, tlen);
        memcpy(msg + tlen, info, info_len);
        msg[tlen + info_len] = i;
        pair_hmac_sha256(prk, 32, msg, tlen + info_len + 1, t);
        tlen = 32;
        size_t n = okm_len < 32 ? okm_len : 32;
        memcpy(okm, t, n); okm += n; okm_len -= n;
    }
    secure_zero(t, sizeof t); secure_zero(msg, sizeof msg);
    return 0;
}

int hybrid_keys(const uint8_t K_main[32], const uint8_t ss[32],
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
    int rc = hkdf_expand(prk, info, sizeof info, okm, 96);                     /* steps 2 and 3 */
    if (rc == 0) { memcpy(Kp, okm, 32); memcpy(Kv, okm + 32, 32); memcpy(Kshared, okm + 64, 32); }
    secure_zero(ikm, sizeof ikm); secure_zero(prk, sizeof prk); secure_zero(okm, sizeof okm);
    return rc;
}

/* Reader, on receiving message 3 (confirmP). The attempt was already counted in on_message1(). */
int on_message3(const uint8_t confirmP[32])
{
    if (!spake2p_check_confirmP(&out, confirmP)) {    /* constant-time compare */
        secure_zero(&out, sizeof out);
        return PAIR_REJECT;                           /* the count stays; at the limit, pairing locks */
    }
    /* Commit first, then answer. A power loss after the store leaves the reader paired and the controller
       not: it simply pairs again. The other order could leave the controller paired and the reader with no key.
       The flash write takes a while: reply osdp_BUSY to polls until it is done. */
    if (flash_store_key(KEY_SC3_BASE, out.k_shared, key_version) != 0) {   /* 256-bit base key, never sent */
        secure_zero(&out, sizeof out);
        return PAIR_REJECT;
    }
    flash_clear_attempts();                           /* cleared only after a verified pairing */
    send_message4(out.confirmV);                      /* the reader's tag goes out only now */
    secure_zero(&out, sizeof out);
    return PAIR_OK;
}
```

## 7. Step 5: run the secure channel with AES-256

OSDP’s current secure channel (often called SC1) uses AES-128 and a base key (SCBK) that is often set by osdp\_KEYSET under a default install key. This design replaces that with the paired K\_shared and moves to AES-256. It is a sketch of one way to do it. It is not the SIA SC3 proposal.

1. At each connection, the controller and the reader exchange fresh 16-byte random values, RndA and RndB, from a proper random source. Many Cortex-M0 parts have no hardware generator (section 9).
2. Both derive session keys: HKDF-Expand(K\_shared, “SC3 session” || RndA || RndB) gives a 32-byte AES-256 key for each direction. The base key never encrypts traffic directly.
3. Each packet is protected with AES-256-CCM. CCM uses only the AES block encryption, so a small reader needs one cipher and no separate MAC code. A suggested tag length is 8 bytes. At 9,600 baud every added byte costs about a millisecond.
4. The nonce is a 4-byte direction and session value plus a 64-bit packet counter, written in a fixed byte order. The low 2 bytes of the counter travel in each packet, and the receiver rebuilds the full counter and accepts only values ahead of the last good one. A lost packet therefore does not break the session. A retry resends the identical bytes, and the receiver answers it from a cached reply. A nonce is never used with different data.
5. The OSDP header is authenticated but not encrypted, so address and length remain visible to the other readers on the bus.

```c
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
```

This sketch survives lost packets by sending the low 16 bits of the counter. If a very long run of packets is lost, the receiver cannot rebuild the counter, and the pair opens a new session. The cache for duplicate replies is not shown.

## 8. Load on a Cortex-M0 reader

> **Update, December 17, 2026:** `M0-BENCHMARKS.md` has emulated Cortex-M0 measurements of this reader (about 2.3 s of compute at 48 MHz, about 23 to 24 KB of RAM, about 33 to 39 KB of flash) and a board run of the same Cortex-M0 build on an STM32H573 (a Cortex-M33 core: about 2.0 s at 48 MHz). Where they differ from the estimates in this section, the measured figures replace them.

On a Cortex-M0 at 48 MHz the pairing is limited by P-256 math in a compact library, not by ML-KEM or the link. One P-256 scalar multiplication takes about 0.9 s there in published measurements, the reader needs three to five of them, and the link adds about 3.2 s. Expect roughly 6 to 8 seconds in total with compact code. Hand-optimized assembly might bring that to 4 to 5 seconds, which is an assumption, not a measurement. Pairing happens once per reader.

None of these figures was measured by us on a Cortex-M0. Our board run (STM32H573, a Cortex-M33 running the Cortex-M0 build) is in `M0-BENCHMARKS.md`; it is not an M0 either. Rows marked *measured* come from our test build or from the cited sources. Rows marked *estimate* are mine.

### Measured or published

| Item | Value | Source |
| --- | --- | --- |
| Pairing payload, hybrid, 4 messages | 2,466 B | message sizes in section 5 |
| Bytes on the wire, hybrid, 25 fragments | 3,066 B (1,585 + 1,481) | our native PC test run, not a board |
| Time to send 3,066 B at 9,600 baud, 8N1 | 3.2 s before polling gaps | arithmetic: 960 B/s |
| Benchmark firmware size, Cortex-M33 | 63 KB flash | our STM32H573 build, with generic Mbed TLS elliptic-curve code and a test harness |
| P-256 ECDH (one scalar multiplication), Cortex-M0 at 48 MHz | 922 ms, about 44 million cycles | [p256-m README](https://github.com/mpg/p256-m) |
| p256-m code size and stack on Cortex-M0 | 2,988 B code, 640 B stack | [p256-m README](https://github.com/mpg/p256-m) |
| ML-KEM-768 keygen + encapsulate + decapsulate, Cortex-M0+ (RP2040, reference C) | 7.08 million cycles total (keygen 2.00M, encapsulation 2.32M, decapsulation 2.75M; decapsulation peak stack 14.2 KB) | [arXiv 2603.19340, Table IV](https://arxiv.org/pdf/2603.19340) |
| X25519 on Cortex-M0, hand-optimized | 3.59 million cycles | [Düll et al.](https://link.springer.com/article/10.1007/s10623-015-0087-1) (a different curve, shown only as a sign of what tuned code can do) |

### Estimated load for the reader at 48 MHz

| Step | Count | Time | Basis |
| --- | --- | --- | --- |
| P-256 scalar multiplications, SPAKE2+ | 5 (3 if w0·M and w0·N are stored) | 4.6 s (2.8 s) | 0.92 s each, from the p256-m figure above |
| ML-KEM-768 encapsulation | 1 | about 48 ms | 2.32 million cycles for encapsulation, from the same paper |
| SHA-256, HMAC, HKDF over about 2.7 KB | 1 | about 5 to 10 ms | my estimate, 80 to 150 cycles per byte |
| Total computation |  | about 2.9 to 4.7 s | sum of the rows above |
| Link time |  | about 3.2 s or more | measured bytes at 960 B/s |
| Whole pairing |  | about 6 to 8 s | computation plus link, run one after the other; polling gaps for 25 or more fragments add to this |

Some compute can overlap with the link. The reader receives X first and then spends about 1.3 s receiving the 1,184-byte ek, so it can start its first multiplications during that time if the serial receive runs from interrupts. That could hide up to about 1.3 s. At 16 MHz the computation takes about three times as long as at 48 MHz.

Once paired, AES-256-CCM on a Cortex-M0 should cost roughly 6,000 to 10,000 cycles per 16-byte block, which is 0.12 to 0.2 ms at 48 MHz. The 9,600-baud link carries about 60 such blocks per second, so encryption would use about 1% of the CPU. This is my estimate. I have no measurement for it.

### Memory, estimated

| Item | Flash | RAM |
| --- | --- | --- |
| P-256 (compact library) | 3 KB (published) | 0.6 KB stack (published) |
| ML-KEM-768, encapsulation only | 8 to 15 KB | 10 to 14 KB stack with reference C code (published decapsulation peak: 14.2 KB) |
| Buffers for ek (1,184 B) and ct (1,088 B) | none | 2.3 KB |
| SHA-256, HMAC, HKDF | 2 to 3 KB | under 0.5 KB |
| AES-256 and CCM | 2 to 4 KB | under 0.5 KB |
| OSDP framing and pairing state | 2 to 4 KB | 0.5 to 1 KB |
| Total | about 20 to 30 KB | about 14 to 20 KB with reference C code |

A part with 16 KB of RAM is too small for reference C code. One with 32 KB is workable, and a memory-optimized ML-KEM build would need less. These are estimates built from the published figures above and typical library sizes. A 32 KB flash part would leave little room for the OSDP 2.2 stack.

### What to measure next

- Run the benchmark build on the STM32H573 for the real link time, message counts and Cortex-M33 cycle counts, in software and with the hardware accelerator.
- Slow the same board’s clock to 48 MHz and 16 MHz with the accelerator off, to approximate a reader-class part.
- Run on an actual Cortex-M0 or M0+ board. These cores have no DWT cycle counter, so the timing hook must use SysTick or a hardware timer.
- Add measured stack and heap high-water marks for each step.

## 9. Known limits

This is a sketch, not a finished design. A review found the points below. Items marked fixed in the text above are listed because they shape what a real implementation must do.

- **Reply deadline.** An OSDP reader answers each poll within about 200 ms, and one P-256 multiplication takes about 0.5 s or more on a Cortex-M0. The test reader (`bench/pair/pd.c`) now computes in eight steps between received bytes and answers osdp\_BUSY (0x79) to every command until MSG2 is ready (section 11). A single step still runs without answering, up to about 0.7 s at 48 MHz and 2.2 s at 16 MHz. The test board now receives by interrupt into a ring, so nothing sent during a step is lost, but the reply still waits for the step to end. Shorter steps would need restartable point multiplication.
- **Guessing the code.** Each pairing attempt is counted in flash before any computation (fixed above). The count and lockout rule are still design choices to be made.
- **Stolen readers.** w0 and L come from the setup code, so a stolen reader allows an offline search of the code. Give every reader its own long random code, for example 20 or more characters or a QR code, not a short number. Only the controller or provisioning tool runs the key derivation, so it can afford a slow or memory-hard function. RFC 9383 names PBKDF2, and another function makes the result non-standard.
- **Quantum attackers.** The hybrid protects against recorded exchanges that are attacked later. An attacker who already has a quantum computer and is active during the pairing can still test code guesses. Sending confirmP first (fixed above) removes the test value the reader would otherwise hand out, but it is not a proof of safety.
- **Unreviewed key schedule.** The combiner, labels and ordering are this document’s own. RFC 9383’s test vectors match only up to K\_main. A cryptographer should review it before use.
- **Libraries.** p256-m exposes only keygen, ECDH, sign and verify, so SPAKE2+ needs its internal point add and arbitrary-point multiply, or another library. The ML-KEM benchmark used PQClean reference C, while the sketch names mlkem-native, whose function names depend on its namespace setting. Check names and stack use against the library actually used.
- **Random numbers.** The scalar y, RndA, RndB and the ML-KEM randomness need a good random source. Many Cortex-M0 parts have none, so a seeded generator with real entropy is needed.
- **Packet size.** It comes from osdp\_PDCAP and may be 128 bytes, which means more fragments and more framing overhead than the 25-fragment test run.
- **Not a standard.** SC3 is a committee proposal, and the AES-256-CCM channel here is not the SIA design.
- **No Cortex-M0 measurement.** The Cortex-M0 figures come from an emulator and from an M33 board running the M0 build (`M0-BENCHMARKS.md`), plus published sources and my estimates. No real Cortex-M0 part has been tested.

Sources: [p256-m README](https://github.com/mpg/p256-m), [Benchmarking ML-KEM and ML-DSA on Cortex-M0+ (arXiv 2603.19340)](https://arxiv.org/pdf/2603.19340), [Düll et al., High-speed Curve25519 on 8-bit, 16-bit and 32-bit microcontrollers](https://link.springer.com/article/10.1007/s10623-015-0087-1), [RFC 9383 (SPAKE2+)](https://www.rfc-editor.org/rfc/rfc9383), the project’s benchmark firmware (`bench/pair/`), and the [HPSP 0.6 implementation draft](https://github.com/highpower-security/hpsp-concept-demo/tree/main/spec) with its [SPAKE2+ explainer](https://github.com/highpower-security/hpsp-concept-demo/blob/main/docs/SPAKE2PLUS.md).

## 10. Compared with HPSP commissioning

HPSP (the High Performance Security Protocol, version 0.6) also pairs a new reader with a setup code and SPAKE2+, and also adds ML-KEM-768. The two designs share the same SPAKE2+ and differ in where the post-quantum part sits, and in what surrounds the pairing. This comparison is from the HPSP 0.6 draft and its SPAKE2+ explainer, read on December 17, 2026.

| | HPSP 0.6 commissioning | This OSDP sketch |
| --- | --- | --- |
| Link | Ethernet, TCP port 7501, open only during a 10-minute pairing window | OSDP over RS-485, 9,600 baud, MFG and MFGREP fragments |
| SPAKE2+ suite | P256-SHA256-HKDF-SHA256-HMAC-SHA256 (RFC 9383) | The same |
| Roles | ACU is the prover, the reader is the verifier | The same (controller prover, reader verifier) |
| Reader stores | w0, L, salt, iteration count | w0 and L |
| Setup code | 8 characters, about 40 bits; PBKDF2-HMAC-SHA256, at least 100,000 iterations, 80 bytes out | Not fixed; the sketch asks for a long random code (20 or more characters or a QR code) because a stolen reader allows an offline search |
| Identities | `HPSP-controller` and the reader's 16-byte UUID | The controller's name and the reader's `osdp_ID` |
| SPAKE2+ context | `HPSP-1 commissioning` | `OSDP-PAIR v0 hybrid` (or `plain`) |
| Message order | Reader sends parameters, ACU sends shareP, reader sends shareV and confirmV, ACU sends confirmP | Controller sends shareP and the ML-KEM key, reader sends shareV and the ciphertext, controller sends confirmP, reader sends confirmV only after confirmP verifies |
| Where ML-KEM-768 sits | In the TLS 1.3 handshake that follows, as the hybrid group `SecP256r1MLKEM768` | Inside the pairing messages, mixed into the key schedule |
| What the pairing produces | A 32-byte pre-shared key for TLS 1.3 (`psk_dhe_ke`, AES-128-GCM) | K_shared, which keys the AES-256-CCM channel in section 7 |
| Key schedule | The standard TLS 1.3 one | This document's own, with no outside review |
| ML-KEM bytes | 1,249 B client key share and 1,153 B server key share (each a P-256 point plus ML-KEM) | 1,184 B key in message 1, 1,088 B ciphertext in message 2 |
| Guess limit | Five failed tries, then a 5-minute lockout that doubles up to one hour; survives power cycles | A count written to flash before any math, with the lockout rule still to be chosen |
| Physical step | Button press opens the window; a reader in service ignores the button | A physical action is suggested after the lockout, not required |
| Proof the reader is genuine | Factory certificate checked inside the TLS (attestation) | None |

What the differences mean:

- **Which secret the ML-KEM half protects.** In HPSP the ML-KEM half protects what runs inside the TLS (attestation, enrollment, the new site certificate). The SPAKE2+ confirmation tags are keyed from SPAKE2+ alone, so a future quantum attacker with a recording could test code guesses against them. HPSP's answer is that a recovered code is of little use, because a reader in service ignores its button. In this sketch the ML-KEM secret also goes into the confirmation keys, so a recording gives no test value for code guesses, even to a quantum attacker. Neither design helps against an attacker who already has a quantum computer during the pairing (section 9).
- **What this sketch lacks.** There is no attestation, so a rogue controller that knows the code could pair a reader, and the sketch does not yet require a button press the way HPSP does. HPSP's lockout rule and window are worked out where this sketch's are open design choices.
- **What HPSP does not have to solve.** It runs on Ethernet with a TLS stack, so it has no 200 ms reply deadline and no 9,600-baud link time. This sketch carries the same ML-KEM bytes over RS-485, which is why pairing takes about 3.2 s of link time and the reader must keep answering polls while it computes.
- **Reader cost.** The SPAKE2+ math is the same in both designs, about 95 M cycles on a Cortex-M0 instruction set. In this sketch the reader only encapsulates, which costs about 2 M cycles more. I have not worked out HPSP's ML-KEM cost on the reader for the commissioning TLS, where the reader is the TLS server.

## 11. Staying responsive on a multi-drop bus

Two things keep the other readers on the RS-485 bus working while one reader pairs: small packets, and osdp\_BUSY while the reader computes.

**Small packets.** The test controller takes the packet size as an option (`--max-packet`, 128 by default). At 200 bytes the hybrid exchange needs 16 polls and about 2,850 bytes on the wire, and no packet holds the bus for longer than 0.21 s at 9,600 baud (a native run with no board involved). `SPLIT-BENCHMARKS.md` measures packet sizes from 64 to 512 bytes, with other readers on the bus and with line errors.

**osdp\_BUSY.** The reader's math is split into eight steps (`spake2p_verifier_begin` and `spake2p_verifier_step` in `bench/pair/spake2p.c`). The last fragment of MSG1 is answered with osdp\_BUSY, which means "received, still working". The main loop then runs one step, reads whatever arrived during it, and answers every command with osdp\_BUSY until MSG2 is ready. The controller then polls for MSG2 as before. A fragment sent while the reader is busy is not taken, and the controller sends it again later. All working values are plain byte arrays in one struct, which is wiped on success and on every error.

| Step | Work | Cycles (M0 emulator) | At 48 MHz | At 16 MHz |
|---|---|---|---|---|
| 0 | check the incoming point, pick y | 0.02 M | under 1 ms | 1 ms |
| 1 | Y = y·G + w0·N | 34.4 M | 0.72 s | 2.15 s |
| 2 | T = X − w0·M | 25.7 M | 0.53 s | 1.60 s |
| 3 | Z = y·T | 24.6 M | 0.51 s | 1.54 s |
| 4 | V = y·L | 24.6 M | 0.51 s | 1.54 s |
| 5 | transcript hash | 0.09 M | under 1 ms | 6 ms |
| 6 | ML-KEM encapsulation (hybrid only) | 2.3 M | 0.05 s | 0.14 s |
| 7 | keys and confirmation tags | 0.56 M | 0.01 s | 0.04 s |

The total is unchanged at 112.2 M cycles, so splitting the work costs nothing measurable. Each step still runs to the end before the reader looks at the line again, so the longest silence is the longest step, not 200 ms. Getting under 200 ms would need the point multiplication itself to be restartable (Mbed TLS has an option for this).

**Tests.** `bench/pair/native/test.sh` runs the reader on a pseudo-terminal with each step stretched by 40 ms and fails unless the reader answered osdp\_BUSY. It runs twice: at the default packet size, and at 200 bytes with polls to a second reader address between fragments. Those polls are simulated, because no second reader exists in the test. The run checks the pairing, wrong-code refusal and the fragment tests as before.

**Receiving during a step.** The board's serial port now receives by interrupt into a 4 KB ring (`main.c`), so a poll, its retry or a poll to another address that arrives during a step is kept rather than overrunning the port's 8-byte receive buffer. The reader handles everything in the ring once the step ends. The report gives `rx_lost`, the bytes lost to a full ring or a hardware overrun since boot, which should stay at 0. The ring adds 4 KB of static RAM to the test image. That is harness memory, not part of the reader's pairing cost. The interrupt's few cycles per received byte are counted in the step it interrupts: at most about 1,000 bytes per second, well under 1% of the step.

**The controller and long steps.** When a step is longer than the controller's 1 s wait for a reply, the controller times out and polls again with the same sequence number. After the step the reader answers both polls, so one reply arrives late. The first controller version gave up on any reply with the wrong sequence number and failed with steps of 1.5 s ("message 0x82 not received" in a native run). That is the board's case at 16 MHz, where the longest step is about 1.9 s. The controller now drops replies left over from earlier commands before it sends a new one, and skips a late reply while it waits. Results record the skipped bytes as `stale_reply_bytes`. The native test has a third run with 1.5 s steps.

**Board run.** Both the M33 and M0 builds have run on the STM32H573I-DK with these changes (`bench/results/board/m33_board.json` and `m0plus_board.json`). With packets of at most 200 bytes and 7 simulated other readers, all pairings succeeded with no lost bytes and no CRC errors. The hybrid pairing on the M0 build took about 9 s at 32 MHz and 12 s at 16 MHz. No real Cortex-M0 or M0+ part has been tested.
