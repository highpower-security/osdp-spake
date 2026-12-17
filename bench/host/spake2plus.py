"""SPAKE2+ (RFC 9383), P-256 / SHA-256 / HKDF-SHA256 / HMAC-SHA256, pure Python, plus the
hybrid with ML-KEM-768 used by the 9600-baud pairing benchmark. Test code: no constant time."""
import hashlib, hmac, os, struct

# ---- P-256 ----
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A = P - 3
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551   # group order ("p" in RFC 9383)
GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
G = (GX, GY)
INF = None

def on_curve(pt):
    if pt is INF: return False
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0

def add(p1, p2):
    if p1 is INF: return p2
    if p2 is INF: return p1
    x1, y1 = p1; x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0: return INF
        l = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        l = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (l * l - x1 - x2) % P
    return (x3, (l * (x1 - x3) - y1) % P)

def mul(k, pt):
    k %= N; r = INF
    while k:
        if k & 1: r = add(r, pt)
        pt = add(pt, pt); k >>= 1
    return r

def neg(pt): return INF if pt is INF else (pt[0], (-pt[1]) % P)

def enc(pt):
    return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")

def dec(b):
    if len(b) == 65 and b[0] == 4:
        pt = (int.from_bytes(b[1:33], "big"), int.from_bytes(b[33:], "big"))
    elif len(b) == 33 and b[0] in (2, 3):
        x = int.from_bytes(b[1:], "big")
        y = pow((x ** 3 + A * x + B) % P, (P + 1) // 4, P)
        if (y & 1) != (b[0] & 1): y = P - y
        pt = (x, y)
    else:
        raise ValueError("bad point")
    if not on_curve(pt): raise ValueError("point not on curve")
    return pt

M = dec(bytes.fromhex("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"))
Np = dec(bytes.fromhex("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"))

# ---- hash, KDF, MAC ----
def sha256(b): return hashlib.sha256(b).digest()
def hkdf_expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:n]
def hkdf(salt, ikm, info, n):
    return hkdf_expand(hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest(), info, n)
def mac(k, m): return hmac.new(k, m, hashlib.sha256).digest()
def lp(b): return struct.pack("<Q", len(b)) + b

# ---- registration: w0, w1 from a setup code (PBKDF2-SHA256, done once, off the device) ----
def derive_w(pw: bytes, id_p: bytes, id_v: bytes, iterations=1000, salt=b"OSDP-SC3-PAIR"):
    s = hashlib.pbkdf2_hmac("sha256", lp(pw) + lp(id_p) + lp(id_v), salt, iterations, 80)
    return int.from_bytes(s[:40], "big") % N, int.from_bytes(s[40:], "big") % N

def registration_record(w0, w1):
    """What the verifier (the reader) stores: w0 and L = w1*G. w1 never goes to the reader."""
    return w0, mul(w1, G)

# ---- the protocol ----
def transcript(ctx, id_p, id_v, X, Y, Z, V, w0):
    return (lp(ctx) + lp(id_p) + lp(id_v) + lp(enc(M)) + lp(enc(Np)) + lp(enc(X)) + lp(enc(Y))
            + lp(enc(Z)) + lp(enc(V)) + lp(w0.to_bytes(32, "big")))

def key_schedule(TT):
    k_main = sha256(TT)
    kc = hkdf(None, k_main, b"ConfirmationKeys", 64)
    return k_main, kc[:32], kc[32:], hkdf(None, k_main, b"SharedKey", 32)

def prover_start(w0, x=None):
    x = x or (int.from_bytes(os.urandom(40), "big") % N)
    return x, add(mul(x, G), mul(w0, M))

def prover_finish(ctx, id_p, id_v, w0, w1, x, X, Y):
    T = add(Y, neg(mul(w0, Np)))
    if T is INF: raise ValueError("bad Y")
    Z, V = mul(x, T), mul(w1, T)
    return transcript(ctx, id_p, id_v, X, Y, Z, V, w0), Z, V

def verifier_respond(ctx, id_p, id_v, w0, L, X, y=None):
    y = y or (int.from_bytes(os.urandom(40), "big") % N)
    Y = add(mul(y, G), mul(w0, Np))
    T = add(X, neg(mul(w0, M)))
    if T is INF: raise ValueError("bad X")
    Z, V = mul(y, T), mul(y, L)
    return Y, transcript(ctx, id_p, id_v, X, Y, Z, V, w0), Z, V

# ---- the hybrid: SPAKE2+ key bound with an ML-KEM-768 shared secret ----
HYBRID_LABEL = b"OSDP-PAIR SPAKE2+ ML-KEM-768 v0"
HYBRID_SALT = b"OSDP-PAIR extract v0"
CONTEXT_HYBRID, CONTEXT_PLAIN = b"OSDP-PAIR v0 hybrid", b"OSDP-PAIR v0 plain"   # the mode is part of the SPAKE2+ context
def hybrid_keys(k_main, ss_kem, ek, ct):
    """Hybrid key schedule (this benchmark's own, not a standard): the SPAKE2+ K_main and the ML-KEM
    shared secret are combined, bound to the ML-KEM public key and ciphertext, and the confirmation
    keys and the final key both come from the result. Breaking either half alone gives nothing."""
    prk = hmac.new(HYBRID_SALT, k_main + ss_kem, hashlib.sha256).digest()   # HKDF-Extract(salt=label, ikm=K_main || ss)
    th = sha256(ek + ct)
    okm = hkdf_expand(prk, HYBRID_LABEL + th, 96)                       # HKDF-Expand(PRK, label || SHA-256(ek || ct))
    return okm[:32], okm[32:64], okm[64:96]                            # K_confirmP, K_confirmV, K_shared
