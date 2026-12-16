#!/usr/bin/env python3
"""Generate RTL test vectors from the golden model (model/mldsa_ref.py).

Writes vectors/*.json consumed by the cocotb testbenches in tb/cocotb/.
Every vector is produced by the ACVP-validated Python model, so RTL tests
compare silicon behavior against a reference that itself matches NIST.

Usage:
    python model/vector_gen.py [--out vectors] [--seed 1] [--cases N]
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(__file__))
import mldsa_ref as m  # noqa: E402

Q = m.Q


def hx(b: bytes) -> str:
    return b.hex().upper()


# ------------------------------------------------------------------ keccak

def gen_keccak(cases: int, rng: random.Random) -> list:
    out = []
    lengths = [0, 1, 3, 167, 168, 169, 200, 336, 337, 1000, 4096]
    for mode in ("128", "256"):
        rate = 168 if mode == "128" else 136
        lens = sorted(set(lengths + [rng.randrange(0, 2000) for _ in range(3)]))
        for ln in lens:
            msg = bytes(rng.randrange(256) for _ in range(ln))
            outlen = rng.choice([1, 2, 8, 31, 32, 33, 48, 64, 65, 128, 136, 168, 200, rate, rate + 1, 2 * rate])
            out.append({"mode": mode, "msg": hx(msg), "outlen": outlen,
                        "expect": hx(m._shake(mode, msg, outlen))})
    return out[:cases * 4]


# -------------------------------------------------------------------- NTT

def gen_ntt(cases: int, rng: random.Random) -> dict:
    polys = []
    # special cases
    polys.append([0] * 256)
    polys.append([1] * 256)
    polys.append([Q - 1] * 256)
    imp = [0] * 256
    imp[0] = 1
    polys.append(imp)
    imp2 = [0] * 256
    imp2[128] = 1
    polys.append(imp2)
    # small-coefficient polys (like s1/s2) and full-range polys
    for _ in range(max(0, cases - 5)):
        if rng.random() < 0.5:
            polys.append([rng.randrange(-4, 5) for _ in range(256)])
        else:
            polys.append([rng.randrange(Q) for _ in range(256)])
    vecs = []
    for p in polys:
        pn = [x % Q for x in p]
        n = m.ntt(pn)
        back = m.intt(n)
        assert back == pn
        vecs.append({"in": pn, "ntt": n, "intt_of_ntt": back, "intt_in": n, "intt_out": pn})
    return {"q": Q, "zeta": m.ZETA, "f_inv": m.F_INV, "zetas": m.ZETAS, "vecs": vecs}


# ------------------------------------------------------------------ modmul

def gen_modmul(cases: int, rng: random.Random) -> list:
    out = []
    edges = [(0, 0), (1, 1), (Q - 1, Q - 1), (Q - 1, 1), (1, Q - 1), (0, Q - 1),
             (2**23 - 1, 2**23 - 1), (Q - 1, 2), (2, Q - 1)]
    for a, b in edges:
        out.append({"a": a, "b": b, "expect": (a * b) % Q})
    for _ in range(cases):
        a = rng.randrange(Q)
        b = rng.randrange(Q)
        out.append({"a": a, "b": b, "expect": (a * b) % Q})
    return out


# ---------------------------------------------------------------- samplers

def gen_rejntt(cases: int, rng: random.Random) -> list:
    out = []
    for _ in range(cases):
        seed = bytes(rng.randrange(256) for _ in range(34))
        out.append({"seed": hx(seed), "coeffs": m.rej_ntt_poly(seed)})
    return out


def gen_rejbnd(cases: int, rng: random.Random) -> list:
    out = []
    for eta in (2, 4):
        for _ in range(cases // 2):
            seed = bytes(rng.randrange(256) for _ in range(66))
            out.append({"seed": hx(seed), "eta": eta, "coeffs": m.rej_bounded_poly(seed, eta)})
    return out


def gen_mask(cases: int, rng: random.Random) -> list:
    out = []
    for ps in (44, 65, 87):
        for _ in range(max(1, cases // 3)):
            seed = bytes(rng.randrange(256) for _ in range(64))
            kappa = rng.choice([0, 1, 5, 255, 256, 65535])
            y = m.expand_mask(seed, kappa, ps)
            out.append({"seed": hx(seed), "kappa": kappa, "ps": ps,
                        "gamma1": m.PARAMS[ps]["gamma1"], "y": y})
    return out


def gen_siball(cases: int, rng: random.Random) -> list:
    out = []
    for ps in (44, 65, 87):
        clen = m.CTILDE_LEN[ps]
        for _ in range(max(1, cases // 3)):
            seed = bytes(rng.randrange(256) for _ in range(clen))
            out.append({"seed": hx(seed), "ps": ps, "tau": m.PARAMS[ps]["tau"],
                        "coeffs": m.sample_in_ball(seed, ps)})
    return out


def gen_expanda(cases: int, rng: random.Random) -> list:
    """ExpandA for -44 only (smallest); full -65/-87 covered at top level."""
    out = []
    for _ in range(cases):
        rho = bytes(rng.randrange(256) for _ in range(32))
        a = m.expand_a(rho, 44)
        out.append({"rho": hx(rho), "ps": 44, "a_hat": a})
    return out


# ------------------------------------------------------- pack / pointwise

def gen_pack(cases: int, rng: random.Random) -> list:
    out = []
    p44 = m.PARAMS[44]
    g1 = p44["gamma1"]
    for _ in range(cases):
        # simple_bit_pack of t1-like polys (values in [0, 1023])
        w = [rng.randrange(1024) for _ in range(256)]
        out.append({"op": "simple_bit_pack", "w": w, "b": 1023, "expect": hx(m.simple_bit_pack(w, 1023))})
        out.append({"op": "simple_bit_unpack", "v": hx(m.simple_bit_pack(w, 1023)), "b": 1023, "expect": w})
        # bit_pack of z-like polys
        z = [rng.randrange(-(g1 - 1), g1 + 1) for _ in range(256)]
        out.append({"op": "bit_pack", "w": z, "a": g1 - 1, "b": g1, "expect": hx(m.bit_pack(z, g1 - 1, g1))})
        out.append({"op": "bit_unpack", "v": hx(m.bit_pack(z, g1 - 1, g1)), "a": g1 - 1, "b": g1, "expect": z})
        # bit_pack of s-like polys (eta=2 and eta=4)
        for eta in (2, 4):
            s = [rng.randrange(-eta, eta + 1) for _ in range(256)]
            out.append({"op": "bit_pack", "w": s, "a": eta, "b": eta, "expect": hx(m.bit_pack(s, eta, eta))})
        # t0-like
        t0 = [rng.randrange(-4095, 4097) for _ in range(256)]
        out.append({"op": "bit_pack", "w": t0, "a": 4095, "b": 4096, "expect": hx(m.bit_pack(t0, 4095, 4096))})
        # w1_encode-style (values in [0, m1-1])
        m1 = (Q - 1) // (2 * p44["gamma2"]) - 1
        w1 = [rng.randrange(m1 + 1) for _ in range(256)]
        out.append({"op": "simple_bit_pack", "w": w1, "b": m1, "expect": hx(m.simple_bit_pack(w1, m1))})
    # hint pack/unpack incl. malformed cases
    omega, k = p44["omega"], p44["k"]
    for _ in range(max(2, cases // 4)):
        h = [[0] * 256 for _ in range(k)]
        total = 0
        while total < omega - rng.randrange(0, 10):
            i = rng.randrange(k)
            j = rng.randrange(256)
            if h[i][j] == 0:
                h[i][j] = 1
                total += 1
        out.append({"op": "hint_bit_pack", "h": h, "omega": omega, "expect": hx(m.hint_bit_pack(h, omega))})
        out.append({"op": "hint_bit_unpack", "v": hx(m.hint_bit_pack(h, omega)), "omega": omega, "k": k,
                    "expect": h})
    # malformed hint: non-increasing positions within a poly
    bad = bytearray(m.hint_bit_pack([[1] + [0] * 255] * k, omega))
    bad[1] = 0  # make positions equal -> malformed
    out.append({"op": "hint_bit_unpack", "v": hx(bytes(bad)), "omega": omega, "k": k, "expect": None})
    return out


def gen_pointwise(cases: int, rng: random.Random) -> list:
    out = []
    g2 = m.PARAMS[44]["gamma2"]
    for _ in range(cases):
        a = rng.randrange(Q)
        b = rng.randrange(Q)
        out.append({"op": "add", "a": a, "b": b, "expect": (a + b) % Q})
        out.append({"op": "sub", "a": a, "b": b, "expect": (a - b) % Q})
        out.append({"op": "mul", "a": a, "b": b, "expect": (a * b) % Q})
        r1, r0 = m.power2_round(a, 13)
        out.append({"op": "power2_round", "a": a, "expect": [r1, r0]})
        d1, d0 = m.decompose(a, g2)
        out.append({"op": "decompose", "a": a, "gamma2": g2, "expect": [d1, d0]})
        z = rng.randrange(-1000, 1001)
        out.append({"op": "make_hint", "z": z, "r": a, "gamma2": g2, "expect": m.make_hint(z, a, g2)})
        h = rng.randrange(2)
        out.append({"op": "use_hint", "h": h, "r": a, "gamma2": g2, "expect": m.use_hint(h, a, g2)})
    return out


# ------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "vectors"))
    ap.add_argument("--seed", type=int, default=0xC0FFEE)
    ap.add_argument("--cases", type=int, default=8)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    os.makedirs(args.out, exist_ok=True)

    files = {
        "keccak_shake.json": gen_keccak(args.cases, rng),
        "ntt.json": gen_ntt(args.cases + 5, rng),
        "modmul.json": gen_modmul(64, rng),
        "sampler_rejntt.json": gen_rejntt(args.cases, rng),
        "sampler_rejbnd.json": gen_rejbnd(args.cases, rng),
        "sampler_mask.json": gen_mask(args.cases, rng),
        "sampler_siball.json": gen_siball(args.cases, rng),
        "sampler_expanda.json": gen_expanda(max(1, args.cases // 4), rng),
        "packunpack.json": gen_pack(args.cases, rng),
        "pointwise.json": gen_pointwise(args.cases, rng),
    }
    for name, data in files.items():
        path = os.path.join(args.out, name)
        with open(path, "w") as f:
            json.dump(data, f, separators=(",", ":"))
        print(f"wrote {path} ({os.path.getsize(path) // 1024} KiB)")


if __name__ == "__main__":
    main()