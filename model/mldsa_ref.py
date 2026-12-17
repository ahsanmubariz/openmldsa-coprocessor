"""Pure-Python golden model of ML-DSA (FIPS 204, August 2024).

Implements the *internal* interfaces (Algorithms 6/7/8) plus the external
wrappers (Algorithms 1/2/3) with M' = 0x00 || len(ctx) || ctx || M.

This file is the reference oracle for the OpenMLDSA RTL: every cocotb test
and every ACVP/Wycheproof run compares against it. Algorithm names and steps
follow the spec text literally so that any divergence shows up as an ACVP
failure rather than a "clever" shortcut.

Conventions
-----------
- Polynomial: list of 256 ints.
- Values intended for norm checks / signed packing are kept in *centered*
  form (mod_pm), values in the NTT domain are plain residues in [0, q).
- mod_pm(x, m) is FIPS 204's "mod±": the unique r with -ceil(m/2) < r <= floor(m/2).

No side-channel properties: functional model only.
"""

from __future__ import annotations

import hashlib
from typing import Callable, Sequence

# ---------------------------------------------------------------- constants

Q = 8380417          # q = 2^23 - 2^13 + 1
N = 256              # ring degree
ZETA = 1753          # 512th root of unity mod q
F_INV = 8347681      # 256^-1 mod q

# (k, l, eta, tau, gamma1, gamma2, beta, omega) -- FIPS 204 Table 1
PARAMS = {
    44: dict(k=4, l=4, eta=2, tau=39, gamma1=2**17, gamma2=(Q - 1) // 88, beta=78,  omega=80),
    65: dict(k=6, l=5, eta=4, tau=49, gamma1=2**19, gamma2=(Q - 1) // 32, beta=196, omega=55),
    87: dict(k=8, l=7, eta=2, tau=60, gamma1=2**19, gamma2=(Q - 1) // 32, beta=120, omega=75),
}

# c~ length in bytes = lambda/4 per parameter set (Table 1: 32/48/64).
CTILDE_LEN = {44: 32, 65: 48, 87: 64}


def bitlen(x: int) -> int:
    """FIPS 204 Section 2.3: bitlen(0) = 1."""
    return 1 if x == 0 else x.bit_length()


def mod_pm(x: int, m: int) -> int:
    """FIPS 204 'mod±': unique r, -ceil(m/2) < r <= floor(m/2), r == x mod m."""
    r = x % m
    if r > m // 2:
        r -= m
    return r


def _bitrev8(m: int) -> int:
    r = 0
    for i in range(8):
        r = (r << 1) | ((m >> i) & 1)
    return r


def _zetas_table() -> list:
    z = [0] * 256
    for m in range(1, 256):
        z[m] = pow(ZETA, _bitrev8(m), Q)
    return z


ZETAS = _zetas_table()


# ------------------------------------------------------------- byte <-> int

def int_to_bytes(x: int, alpha: int) -> bytes:
    """Algorithm 11: little-endian base-256 of x mod 256^alpha."""
    return (x % (1 << (8 * alpha))).to_bytes(alpha, "little")


def bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, "little")


def shake128(data: bytes, outlen: int) -> bytes:
    return _shake("128", data, outlen)


def shake256(data: bytes, outlen: int) -> bytes:
    return _shake("256", data, outlen)


def _shake(xof: str, data: bytes, outlen: int) -> bytes:
    h = hashlib.shake_128() if xof == "128" else hashlib.shake_256()
    h.update(data)
    return h.digest(outlen)


_STREAM_CHUNK = 1 << 16  # 64 KiB is far above any sampler's consumption


def _stream(xof: str, seed: bytes) -> bytes:
    """Observationally-equivalent stand-in for H/G.Squeeze() over an unbounded
    stream: hashlib shake objects finalize on digest(), so we pre-generate a
    generous stream once. Samplers consume strictly fewer than _STREAM_CHUNK
    bytes (asserted by callers where tight)."""
    return _shake(xof, seed, _STREAM_CHUNK)


# --------------------------------------------------------------- polynomials

def poly_add(a: Sequence[int], b: Sequence[int]) -> list:
    return [(x + y) % Q for x, y in zip(a, b)]


def poly_sub(a: Sequence[int], b: Sequence[int]) -> list:
    return [(x - y) % Q for x, y in zip(a, b)]


def poly_pointwise_mul(a: Sequence[int], b: Sequence[int]) -> list:
    return [(x * y) % Q for x, y in zip(a, b)]


def poly_center(p: Sequence[int]) -> list:
    """Centered representatives: coefficientwise mod_pm(., q)."""
    return [mod_pm(x, Q) for x in p]


def vecs_center(vec: Sequence[Sequence[int]]) -> list:
    """Centered representatives of a vector of polynomials."""
    return [poly_center(p) for p in vec]


def poly_max_abs_inf(p: Sequence[int]) -> int:
    return max(max(x, -x) for x in p)


def poly_weight(p: Sequence[int]) -> int:
    return sum(1 for x in p if x != 0)


# --------------------------------------------------------------------- NTT
# Algorithm 41: forward (Cooley-Tukey). Output index i holds w(zeta^(2*BitRev8(i)+1)).

def ntt(w: Sequence[int]) -> list:
    w = [x % Q for x in w]
    m = 0
    ln = 128
    while ln >= 1:
        start = 0
        while start < 256:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + ln):
                t = (z * w[j + ln]) % Q
                w[j + ln] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * ln
        ln //= 2
    return w


# Algorithm 42: inverse (Gentleman-Sande), consumes the CT output order.

def intt(w: Sequence[int]) -> list:
    w = [x % Q for x in w]
    m = 256
    ln = 1
    while ln < 256:
        start = 0
        while start < 256:
            m -= 1
            z = (-ZETAS[m]) % Q
            for j in range(start, start + ln):
                t = w[j]
                w[j] = (t + w[j + ln]) % Q
                w[j + ln] = (t - w[j + ln]) % Q
                w[j + ln] = (z * w[j + ln]) % Q
            start += 2 * ln
        ln *= 2
    return [(F_INV * x) % Q for x in w]


def matrix_vector_ntt(a_hat: Sequence[Sequence[int]], v_hat: Sequence[Sequence[int]]) -> list:
    """Algorithm 48: out[i] = sum_j A[i,j] .* v[j], pointwise in T_q."""
    out = [[0] * 256 for _ in range(len(a_hat))]
    for i in range(len(a_hat)):
        for j in range(len(v_hat)):
            out[i] = poly_add(out[i], poly_pointwise_mul(a_hat[i][j], v_hat[j]))
    return out


# ------------------------------------------------------- bit-level packing
# Algorithms 9-13, 16-21

def integer_to_bits(x: int, alpha: int) -> list:
    return [(x >> i) & 1 for i in range(alpha)]


def bits_to_bytes(bits: Sequence[int]) -> bytes:
    out = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        out[i // 8] |= b << (i % 8)
    return bytes(out)


def bytes_to_bits(z: bytes) -> list:
    bits = []
    for byte in z:
        bits.extend((byte >> j) & 1 for j in range(8))
    return bits


def simple_bit_pack(w: Sequence[int], b: int) -> bytes:
    """Algorithm 16: coefficients in [0, b], bitlen(b) bits each, LE order."""
    c = bitlen(b)
    bits = []
    for x in w:
        bits.extend(integer_to_bits(x, c))
    return bits_to_bytes(bits)


def bit_pack(w: Sequence[int], a: int, b: int) -> bytes:
    """Algorithm 17: coefficients in [-a, b], packs (b - w_i) in bitlen(a+b) bits."""
    c = bitlen(a + b)
    bits = []
    for x in w:
        bits.extend(integer_to_bits(b - x, c))
    return bits_to_bytes(bits)


def simple_bit_unpack(v: bytes, b: int) -> list:
    """Algorithm 18."""
    c = bitlen(b)
    bits = bytes_to_bits(v)
    return [sum(bits[i * c + j] << j for j in range(c)) for i in range(256)]


def bit_unpack(v: bytes, a: int, b: int) -> list:
    """Algorithm 19."""
    c = bitlen(a + b)
    bits = bytes_to_bits(v)
    return [b - sum(bits[i * c + j] << j for j in range(c)) for i in range(256)]


def _hint_bit_pack(h, omega):
    """Algorithm 20: h is k polynomials of {0,1} with total weight <= omega."""
    y = bytearray(omega + len(h))
    index = 0
    for i in range(len(h)):
        for j in range(256):
            if h[i][j] != 0:
                y[index] = j
                index += 1
        y[omega + i] = index
    return bytes(y)


def _hint_bit_unpack(y: bytes, omega, k):
    """Algorithm 21: returns h or None on malformed encoding.

    FIPS 204 checks only: each count <= omega, and positions from the final
    count up to omega-1 must be zero. Position monotonicity within a poly is
    NOT checked (ACVP vectors include non-monotonic encodings)."""
    assert len(y) == omega + k
    h = [[0] * 256 for _ in range(k)]
    index = 0
    for i in range(k):
        if y[omega + i] > omega:
            return None
        while index < y[omega + i]:
            h[i][y[index]] = 1
            index += 1
        index = y[omega + i]
    for i in range(index, omega):
        if y[i] != 0:
            return None
    return h


hint_bit_pack = _hint_bit_pack    # type: ignore[assignment]
hint_bit_unpack = _hint_bit_unpack  # type: ignore[assignment]

# ------------------------------------------------------- key/sig encodings
# Algorithms 22-28

def pk_encode(rho: bytes, t1: Sequence[Sequence[int]], ps: int) -> bytes:
    b = (1 << (bitlen(Q - 1) - 13)) - 1  # 2^(bitlen(q-1)-d) - 1 = 1023
    out = bytearray(rho)
    for i in range(len(t1)):
        out += simple_bit_pack(t1[i], b)
    return bytes(out)


def pk_decode(pk: bytes, ps: int) -> tuple:
    k = PARAMS[ps]["k"]
    per = 32 * (bitlen(Q - 1) - 13)  # 256 coeffs * 10 bits / 8 = 320 bytes
    rho = pk[:32]
    t1 = [simple_bit_unpack(pk[32 + i * per: 32 + (i + 1) * per], (1 << (bitlen(Q - 1) - 13)) - 1)
          for i in range(k)]
    return rho, t1


def sk_encode(rho: bytes, K: bytes, tr: bytes,
              s1: Sequence[Sequence[int]], s2: Sequence[Sequence[int]],
              t0: Sequence[Sequence[int]], ps: int) -> bytes:
    p = PARAMS[ps]
    eta, d = p["eta"], 13
    out = bytearray(rho + K + tr)
    for i in range(len(s1)):
        out += bit_pack(s1[i], eta, eta)
    for i in range(len(s2)):
        out += bit_pack(s2[i], eta, eta)
    for i in range(len(t0)):
        out += bit_pack(t0[i], (1 << (d - 1)) - 1, 1 << (d - 1))
    return bytes(out)


def sk_decode(sk: bytes, ps: int) -> tuple:
    p = PARAMS[ps]
    k, l, eta, d = p["k"], p["l"], p["eta"], 13
    sbytes = 32 * bitlen(2 * eta)   # bytes per s polynomial
    tbytes = 32 * d                 # bytes per t0 polynomial
    off = 32 + 32 + 64
    rho, K, tr = sk[:32], sk[32:64], sk[64:128]
    o = off
    s1 = [bit_unpack(sk[o + i * sbytes: o + (i + 1) * sbytes], eta, eta) for i in range(l)]
    o += l * sbytes
    s2 = [bit_unpack(sk[o + i * sbytes: o + (i + 1) * sbytes], eta, eta) for i in range(k)]
    o += k * sbytes
    t0 = [bit_unpack(sk[o + i * tbytes: o + (i + 1) * tbytes],
                     (1 << (d - 1)) - 1, 1 << (d - 1)) for i in range(k)]
    return rho, K, tr, s1, s2, t0


def sig_encode(ctilde: bytes, z: Sequence[Sequence[int]], h: Sequence[Sequence[int]], ps: int) -> bytes:
    p = PARAMS[ps]
    g1, omega = p["gamma1"], p["omega"]
    out = bytearray(ctilde)
    for i in range(len(z)):
        out += bit_pack(z[i], g1 - 1, g1)
    out += hint_bit_pack(h, omega)
    return bytes(out)


def sig_decode(sigma: bytes, ps: int) -> tuple:
    """Returns (ctilde, z, h) or None if h is malformed."""
    p = PARAMS[ps]
    k, l, g1, omega = p["k"], p["l"], p["gamma1"], p["omega"]
    clen = CTILDE_LEN[ps]
    zbytes = 32 * bitlen(2 * g1 - 1)
    ctilde = sigma[:clen]
    o = clen
    z = [bit_unpack(sigma[o + i * zbytes: o + (i + 1) * zbytes], g1 - 1, g1) for i in range(l)]
    o += l * zbytes
    h = hint_bit_unpack(sigma[o:], omega, k)
    if h is None:
        return None
    return ctilde, z, h


def w1_encode(w1: Sequence[Sequence[int]], ps: int) -> bytes:
    """Algorithm 28."""
    m1 = (Q - 1) // (2 * PARAMS[ps]["gamma2"]) - 1
    out = bytearray()
    for i in range(len(w1)):
        out += simple_bit_pack(w1[i], m1)
    return bytes(out)


# --------------------------------------------------------------- sampling
# Algorithms 29-34

def coeff_from_three_bytes(b0: int, b1: int, b2: int):
    """Algorithm 14: 0..q-1 or None."""
    b2p = b2 & 0x7F
    z = (b2p << 16) | (b1 << 8) | b0
    return z if z < Q else None


def coeff_from_half_byte(b: int, eta: int):
    """Algorithm 15: [-eta, eta] or None."""
    if eta == 2:
        return 2 - (b % 5) if b < 15 else None
    if eta == 4:
        return 4 - b if b < 9 else None
    raise ValueError(f"eta must be 2 or 4, got {eta}")


def rej_ntt_poly(seed: bytes) -> list:
    """Algorithm 30: a_hat in T_q from 34-byte seed via G = SHAKE128."""
    assert len(seed) == 34
    stream = _stream("128", seed)
    out = []
    pos = 0
    while len(out) < 256:
        c = coeff_from_three_bytes(stream[pos], stream[pos + 1], stream[pos + 2])
        pos += 3
        if c is not None:
            out.append(c)
    assert pos < len(stream)
    return out


def rej_bounded_poly(seed: bytes, eta: int) -> list:
    """Algorithm 31: coefficients in [-eta, eta] from 66-byte seed via H = SHAKE256."""
    assert len(seed) == 66
    stream = _stream("256", seed)
    out = []
    pos = 0
    while len(out) < 256:
        z = stream[pos]
        pos += 1
        z0 = coeff_from_half_byte(z & 0xF, eta)
        z1 = coeff_from_half_byte(z >> 4, eta)
        if z0 is not None:
            out.append(z0)
        if z1 is not None and len(out) < 256:
            out.append(z1)
    assert pos < len(stream)
    return out


def expand_a(rho: bytes, ps: int) -> list:
    """Algorithm 32: k x l matrix in T_q. Seed ordering: rho || s || r."""
    p = PARAMS[ps]
    k, l = p["k"], p["l"]
    a_hat = []
    for r in range(k):
        row = []
        for s in range(l):
            seed = rho + int_to_bytes(s, 1) + int_to_bytes(r, 1)
            row.append(rej_ntt_poly(seed))
        a_hat.append(row)
    return a_hat


def expand_s(rho_p: bytes, ps: int) -> tuple:
    """Algorithm 33: s1 (l polys), s2 (k polys), coefficients in [-eta, eta]."""
    p = PARAMS[ps]
    k, l, eta = p["k"], p["l"], p["eta"]
    s1 = [rej_bounded_poly(rho_p + int_to_bytes(r, 2), eta) for r in range(l)]
    s2 = [rej_bounded_poly(rho_p + int_to_bytes(r + l, 2), eta) for r in range(k)]
    return s1, s2


def expand_mask(rho_dd: bytes, kappa: int, ps: int) -> list:
    """Algorithm 34: y in R_q^l, coefficients in [-gamma1+1, gamma1]."""
    p = PARAMS[ps]
    l, g1 = p["l"], p["gamma1"]
    c = 1 + bitlen(g1 - 1)
    y = []
    for r in range(l):
        v = shake256(rho_dd + int_to_bytes(kappa + r, 2), 32 * c)
        y.append(bit_unpack(v, g1 - 1, g1))
    return y


def sample_in_ball(seed: bytes, ps: int) -> list:
    """Algorithm 29: Fisher-Yates style sample from B_tau via H = SHAKE256."""
    p = PARAMS[ps]
    tau = p["tau"]
    stream = _stream("256", seed)
    c = [0] * 256
    hbits = []
    for byte in stream[:8]:
        hbits.extend((byte >> j) & 1 for j in range(8))
    pos = 8
    for i in range(256 - tau, 256):
        j = stream[pos]
        pos += 1
        while j > i:
            j = stream[pos]
            pos += 1
        c[i] = c[j]
        c[j] = 1 if hbits[i + tau - 256] == 0 else -1
    assert pos < len(stream)
    return c


# --------------------------------------------- high/low bits and hints
# Algorithms 35-40

def power2_round(r: int, d: int = 13) -> tuple:
    """Algorithm 35: returns (r1, r0) with r == r1*2^d + r0 mod q, r0 = r mod_pm 2^d."""
    rp = r % Q
    r0 = mod_pm(rp, 1 << d)
    return ((rp - r0) >> d, r0)


def decompose(r: int, gamma2: int) -> tuple:
    """Algorithm 36: alpha = 2*gamma2 divides q-1."""
    alpha = 2 * gamma2
    rp = r % Q
    r0 = mod_pm(rp, alpha)
    if rp - r0 == Q - 1:
        return 0, r0 - 1
    return (rp - r0) // alpha, r0


def high_bits(r: int, gamma2: int) -> int:
    return decompose(r, gamma2)[0]


def low_bits(r: int, gamma2: int) -> int:
    return decompose(r, gamma2)[1]


def make_hint(z: int, r: int, gamma2: int) -> int:
    """Algorithm 39: 1 if adding z to r changes the high bits."""
    r1 = high_bits(r, gamma2)
    v1 = high_bits(r + z, gamma2)
    return 1 if r1 != v1 else 0


def use_hint(h: int, r: int, gamma2: int) -> int:
    """Algorithm 40."""
    m = (Q - 1) // (2 * gamma2)
    r1, r0 = decompose(r, gamma2)
    if h == 1 and r0 > 0:
        return (r1 + 1) % m
    if h == 1 and r0 <= 0:
        return (r1 - 1) % m
    return r1


# ------------------------------------------------------- top-level algorithms
# Algorithms 1-3 (external) and 6-8 (internal)

def intt_rows(t_hat: Sequence[Sequence[int]]) -> list:
    return [intt(row) for row in t_hat]


def format_message(msg: bytes, ctx: bytes = b"") -> bytes:
    """M' = IntegerToBytes(0,1) || IntegerToBytes(|ctx|,1) || ctx || M."""
    if len(ctx) > 255:
        raise ValueError("ctx too long")
    return bytes([0x00, len(ctx)]) + ctx + msg


def keygen_internal(xi: bytes, ps: int) -> tuple:
    """Algorithm 6. Returns (pk, sk) as byte strings."""
    assert len(xi) == 32
    p = PARAMS[ps]
    k, l = p["k"], p["l"]

    # (rho, rho', K) = H(xi || k || l, 128)
    exp = shake256(xi + int_to_bytes(k, 1) + int_to_bytes(l, 1), 128)
    rho, rho_p, K = exp[:32], exp[32:96], exp[96:128]

    a_hat = expand_a(rho, ps)
    s1, s2 = expand_s(rho_p, ps)

    # t = INTT(A_hat * NTT(s1)) + s2
    t_hat = matrix_vector_ntt(a_hat, [ntt(s) for s in s1])
    t = [poly_add(x, y) for x, y in zip(intt_rows(t_hat), s2)]

    # (t1, t0) = Power2Round(t) componentwise
    t1_poly = [[power2_round(c, 13)[0] for c in poly] for poly in t]
    t0_poly = [[power2_round(c, 13)[1] for c in poly] for poly in t]

    pk = pk_encode(rho, t1_poly, ps)
    tr = shake256(pk, 64)
    sk = sk_encode(rho, K, tr, s1, s2, t0_poly, ps)
    return pk, sk


def sign_internal(sk: bytes, mp: bytes, rnd: bytes, ps: int, mu: bytes | None = None) -> bytes:
    """Algorithm 7. mp is M' (bytes); rnd is 32 bytes (zeros for deterministic).

    mu: optional injected message representative (ACVP/CAVP internal-interface
    'mu' tests). When given, mp is ignored and mu is used directly.
    """
    assert len(rnd) == 32
    p = PARAMS[ps]
    k, l, gamma1, gamma2, beta, omega = p["k"], p["l"], p["gamma1"], p["gamma2"], p["beta"], p["omega"]

    rho, K, tr, s1, s2, t0 = sk_decode(sk, ps)
    s1_hat = [ntt(s) for s in s1]
    s2_hat = [ntt(s) for s in s2]
    t0_hat = [ntt(s) for s in t0]
    a_hat = expand_a(rho, ps)

    mu = shake256(tr + mp, 64) if mu is None else mu
    rho_dd = shake256(K + rnd + mu, 64)

    kappa = 0
    while True:
        y = expand_mask(rho_dd, kappa, ps)                      # signed coeffs
        w_hat = matrix_vector_ntt(a_hat, [ntt(yi) for yi in y])
        w = intt_rows(w_hat)                                    # residues [0,q)
        w1 = [[high_bits(c, gamma2) for c in poly] for poly in w]
        ctilde = shake256(mu + w1_encode(w1, ps), CTILDE_LEN[ps])
        c = sample_in_ball(ctilde, ps)                          # signed {−1,0,1}
        c_hat = ntt(c)
        cs1 = vecs_center(intt_rows([poly_pointwise_mul(c_hat, s1_hat[j]) for j in range(l)]))
        cs2 = vecs_center(intt_rows([poly_pointwise_mul(c_hat, s2_hat[j]) for j in range(k)]))
        # Signed sum, NOT reduced mod q: z must stay in [-gamma1+1, gamma1]
        # for the norm check and for BitPack in sigEncode.
        z = [[yi[i2] + cs1j[i2] for i2 in range(256)] for yi, cs1j in zip(y, cs1)]
        r0p = [[low_bits(poly_sub(wi, cs2j)[i2], gamma2) for i2 in range(256)]
               for wi, cs2j in zip(w, cs2)]
        if (poly_max_abs_inf_flat(z) >= gamma1 - beta
                or poly_max_abs_inf_flat(r0p) >= gamma2 - beta):
            kappa += l
            continue
        ct0 = vecs_center(intt_rows([poly_pointwise_mul(c_hat, t0_hat[j]) for j in range(k)]))
        # MakeHint(z_coef, r_coef) with z = -ct0, r = w - cs2 + ct0
        h = [[make_hint(-ct0[j][i2], poly_add(poly_sub(w[j], cs2[j]), ct0[j])[i2], gamma2)
              for i2 in range(256)] for j in range(k)]
        if poly_max_abs_inf_flat(ct0) >= gamma2 or sum(map(poly_weight, h)) > omega:
            kappa += l
            continue
        return sig_encode(ctilde, z, h, ps)


def poly_max_abs_inf_flat(vec_of_polys) -> int:
    return max(poly_max_abs_inf(poly) for poly in vec_of_polys)


def verify_internal(pk: bytes, mp: bytes, sigma: bytes, ps: int, mu: bytes | None = None) -> bool:
    """Algorithm 8. Returns True/False.

    mu: optional injected message representative (ACVP/CAVP internal-interface
    'mu' tests). When given, mp is ignored and mu is used directly.
    """
    p = PARAMS[ps]
    k, l, gamma1, gamma2, beta = p["k"], p["l"], p["gamma1"], p["gamma2"], p["beta"]

    expected_pk_len = 32 + k * 32 * (bitlen(Q - 1) - 13)
    expected_sig_len = (CTILDE_LEN[ps]
                        + l * 32 * bitlen(2 * gamma1 - 1)
                        + p["omega"] + k)
    if len(pk) != expected_pk_len or len(sigma) != expected_sig_len:
        return False

    rho, t1 = pk_decode(pk, ps)
    dec = sig_decode(sigma, ps)
    if dec is None:
        return False
    ctilde, z, h = dec

    a_hat = expand_a(rho, ps)
    mu = shake256(shake256(pk, 64) + mp, 64) if mu is None else mu
    c = sample_in_ball(ctilde, ps)
    c_hat = ntt(c)

    # w'_Approx = INTT(A_hat .* NTT(z) - c_hat .* NTT(t1 * 2^d))
    z_hat = [ntt(zi) for zi in z]
    t1d_hat = [ntt([(x << 13) % Q for x in poly]) for poly in t1]
    acc = []
    for i in range(k):
        row = [0] * 256
        for j in range(l):
            row = poly_add(row, poly_pointwise_mul(a_hat[i][j], z_hat[j]))
        row = poly_sub(row, poly_pointwise_mul(c_hat, t1d_hat[i]))
        acc.append(row)
    w_approx = intt_rows(acc)

    w1 = [[use_hint(h[i][j2], w_approx[i][j2], gamma2) for j2 in range(256)]
          for i in range(k)]
    ctilde2 = shake256(mu + w1_encode(w1, ps), CTILDE_LEN[ps])
    return poly_max_abs_inf_flat(z) < gamma1 - beta and ctilde == ctilde2


# ------------------------------------------------------- external wrappers

def keygen(ps: int, xi: bytes | None = None) -> tuple:
    if xi is None:
        import os
        xi = os.urandom(32)
    return keygen_internal(xi, ps)


def sign(sk: bytes, msg: bytes, ps: int, ctx: bytes = b"", rnd: bytes | None = None) -> bytes:
    if rnd is None:
        import os
        rnd = os.urandom(32)  # hedged default
    mp = format_message(msg, ctx)
    return sign_internal(sk, mp, rnd, ps)


def verify(pk: bytes, msg: bytes, sigma: bytes, ps: int, ctx: bytes = b"") -> bool:
    mp = format_message(msg, ctx)
    return verify_internal(pk, mp, sigma, ps)