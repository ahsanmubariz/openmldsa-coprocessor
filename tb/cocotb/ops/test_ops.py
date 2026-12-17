"""cocotb testbench for rtl/core/mldsa_ops.v — per-coefficient
combinational ops for ML-DSA Sign (FIPS 204 Alg 4): CENTER,
POWER2ROUND, DECOMPOSE, HIGHBITS, LOWBITS, MAKEHINT.

Expectations come from model/mldsa_ref.py (power2_round, decompose,
high_bits, low_bits, make_hint, mod_pm — the same oracle the RTL header
cites). The DUT is purely combinational (no clock port), so each vector
is driven, allowed to settle with a Timer, and sampled — the
combinational analogue of the house drive/ReadOnly/NextTimeStep pattern
used by the clocked TBs.

Coverage:
  * exhaustive small ranges: full 14-bit low space + top of range for
    POWER2ROUND (unsigned and signed), CENTER around every boundary;
  * boundary values for the DECOMPOSE family and MAKEHINT on all three
    parameter sets (0, 1, q-1, (q-1)/2, gamma2, 2*gamma2, alpha/2±1,
    2^13±1, q-2^13, gamma1-beta, m*alpha special case, ...);
  * ~50k random values (residues in [0,q) and signed values in
    [-2^22, 2^22)) through the full op matrix on all three ps;
  * reserved op codes and the unsigned pre-reduce path (x in [q, 2^23)).
"""

import os
import random
import sys

import cocotb
from cocotb.triggers import Timer

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "model"))
import mldsa_ref as ref  # noqa: E402

Q = 8380417
MASK23 = (1 << 23) - 1

# op codes must mirror rtl/core/mldsa_ops.v
OP_CENTER, OP_P2R, OP_DEC, OP_HI, OP_LO, OP_MH = range(6)

PS_LIST = (44, 65, 87)
GAMMA2 = {ps: ref.PARAMS[ps]["gamma2"] for ps in PS_LIST}
ALPHA = {ps: 2 * GAMMA2[ps] for ps in PS_LIST}
MM = {ps: (Q - 1) // ALPHA[ps] for ps in PS_LIST}

# golden parameter sanity (guards against PARAMS drift)
assert GAMMA2 == {44: 95232, 65: 261888, 87: 261888}, GAMMA2
assert ALPHA == {44: 190464, 65: 523776, 87: 523776}, ALPHA
assert MM == {44: 44, 65: 16, 87: 16}, MM


def signed23(v):
    v &= MASK23
    return v - (1 << 23) if v >> 22 else v


async def drive(dut, op, ps, x_signed, x, y=0):
    """Drive one vector; return (r_out, r0_out signed, h_out).

    x is a Python int: an unsigned value when x_signed == 0, or a signed
    value (negative allowed) when x_signed == 1 — driven as its 23-bit
    two's-complement pattern either way. y is always signed.
    """
    dut.op.value = op
    dut.ps44.value = 1 if ps == 44 else 0
    dut.x_signed.value = 1 if x_signed else 0
    dut.x.value = x & MASK23
    dut.y.value = y & MASK23
    await Timer(2, unit="ns")  # combinational settle (DUT has no clock)
    # r_out is two's-complement signed for CENTER (non-negative for every
    # other op, where signed23 is the identity); r0_out is always signed.
    return (signed23(int(dut.r_out.value)),
            signed23(int(dut.r0_out.value)),
            int(dut.h_out.value))


def expect(op, ps, x_signed, x, y):
    """Golden expectation tuple for one drive, from model/mldsa_ref.py."""
    xv = signed23(x) if x_signed else x  # mathematical value of x
    if op == OP_CENTER:
        return (ref.mod_pm(xv, Q), 0, 0)
    if op == OP_P2R:
        r1, r0 = ref.power2_round(xv)
        return (r1, r0, 0)
    if op == OP_DEC:
        r1, r0 = ref.decompose(xv, GAMMA2[ps])
        return (r1, r0, 0)
    if op == OP_HI:
        return (ref.high_bits(xv, GAMMA2[ps]), 0, 0)
    if op == OP_LO:
        return (0, ref.low_bits(xv, GAMMA2[ps]), 0)
    if op == OP_MH:
        return (0, 0, ref.make_hint(signed23(y), xv, GAMMA2[ps]))
    raise AssertionError("bad op %r" % op)


def boundaries(ps):
    """Edge values in [0, q) for one parameter set (task list + derived)."""
    g2, alpha, m = GAMMA2[ps], ALPHA[ps], MM[ps]
    g1mb = ref.PARAMS[ps]["gamma1"] - ref.PARAMS[ps]["beta"]
    vals = [0, 1, Q - 1, Q - 2, (Q - 1) // 2,
            g2, 2 * g2, alpha // 2 - 1, alpha // 2, alpha // 2 + 1,
            alpha - 1, alpha, alpha + 1,
            (m - 1) * alpha, (m - 1) * alpha + 1, m * alpha,  # m*alpha == q-1
            4095, 4096, 4097, Q - 4096,
            8191, 8192, 8193, Q - 8192,
            g1mb]
    return sorted(set(v for v in vals if 0 <= v < Q))


@cocotb.test(timeout_time=100, timeout_unit="ms")
async def test_p2r_exhaustive(dut):
    """POWER2ROUND: exhaustive over the full low 14-bit space, the top of
    the residue space, and the signed mirror range (golden reduces mod q)."""
    for u in range(0, 1 << 14):
        got = await drive(dut, OP_P2R, 44, 0, u)
        exp = expect(OP_P2R, 44, 0, u, 0)
        assert got == exp, "p2r u=%d: %s != %s" % (u, got, exp)
    for u in range(Q - (1 << 14), Q):
        got = await drive(dut, OP_P2R, 44, 0, u)
        exp = expect(OP_P2R, 44, 0, u, 0)
        assert got == exp, "p2r u=%d: %s != %s" % (u, got, exp)
    for s in range(-(1 << 14), 1 << 14):
        got = await drive(dut, OP_P2R, 44, 1, s)
        exp = expect(OP_P2R, 44, 1, s, 0)
        assert got == exp, "p2r s=%d: %s != %s" % (s, got, exp)
    # model sanity anchors
    assert ref.power2_round(Q - 1) == (1023, 0)   # q-1 == 1023 * 2^13
    assert ref.power2_round(-1) == (1023, 0)


@cocotb.test(timeout_time=50, timeout_unit="ms")
async def test_center_exhaustive(dut):
    """CENTER: exhaustive around both ends of [0,q) and the (q-1)/2 flip,
    plus signed values (golden maps out-of-half-range signed values to
    their residue)."""
    ranges = [range(0, 512), range(Q - 512, Q),
              range((Q - 1) // 2 - 8, (Q - 1) // 2 + 9)]
    for u in ranges[0]:
        got = await drive(dut, OP_CENTER, 44, 0, u)
        exp = expect(OP_CENTER, 44, 0, u, 0)
        assert got == exp, "center u=%d: %s != %s" % (u, got, exp)
    for u in ranges[1]:
        got = await drive(dut, OP_CENTER, 44, 0, u)
        exp = expect(OP_CENTER, 44, 0, u, 0)
        assert got == exp, "center u=%d: %s != %s" % (u, got, exp)
    for u in ranges[2]:
        got = await drive(dut, OP_CENTER, 44, 0, u)
        exp = expect(OP_CENTER, 44, 0, u, 0)
        assert got == exp, "center u=%d: %s != %s" % (u, got, exp)
    signed = list(range(-512, 512)) + [
        -(Q - 1) // 2 - 1, -(Q - 1) // 2, (Q - 1) // 2 + 1,  # flip edges
        -(2 ** 22), -(2 ** 22) + 1, 2 ** 22 - 1, 2 ** 22 - 2, -100000, 100000]
    for s in signed:
        got = await drive(dut, OP_CENTER, 44, 1, s)
        exp = expect(OP_CENTER, 44, 1, s, 0)
        assert got == exp, "center s=%d: %s != %s" % (s, got, exp)
    # anchors: residues map into (-q/2, q/2]
    assert ref.mod_pm(Q - 1, Q) == -1
    assert ref.mod_pm((Q - 1) // 2, Q) == (Q - 1) // 2


@cocotb.test(timeout_time=100, timeout_unit="ms")
async def test_decompose_boundaries(dut):
    """DECOMPOSE/HIGHBITS/LOWBITS: boundary list on all three ps (incl.
    the q-1 special case -> (0, -1)), exhaustive low range, signed inputs."""
    for ps in PS_LIST:
        g2 = GAMMA2[ps]
        assert ref.decompose(Q - 1, g2) == (0, -1), "special-case sanity"
        for u in boundaries(ps):
            for op in (OP_DEC, OP_HI, OP_LO):
                got = await drive(dut, op, ps, 0, u)
                exp = expect(op, ps, 0, u, 0)
                assert got == exp, \
                    "ps=%d op=%d u=%d: %s != %s" % (ps, op, u, got, exp)
        # exhaustive low range (DEC returns both halves at once)
        for u in range(0, 4096):
            got = await drive(dut, OP_DEC, ps, 0, u)
            r1, r0 = ref.decompose(u, g2)
            assert got == (r1, r0, 0), \
                "ps=%d dec u=%d: %s != %s" % (ps, u, got, (r1, r0, 0))
        # signed inputs — golden reduces mod q first
        svals = list(range(-64, 0)) + [-4096, -4097, -8192,
                                       -(2 ** 22), -(2 ** 22) + 1, -100000]
        for s in svals:
            got = await drive(dut, OP_DEC, ps, 1, s)
            r1, r0 = ref.decompose(s, g2)
            assert got == (r1, r0, 0), \
                "ps=%d dec s=%d: %s != %s" % (ps, s, got, (r1, r0, 0))
            got = await drive(dut, OP_HI, ps, 1, s)
            exp = (ref.high_bits(s, g2), 0, 0)
            assert got == exp, "ps=%d hi s=%d: %s != %s" % (ps, s, got, exp)


@cocotb.test(timeout_time=50, timeout_unit="ms")
async def test_make_hint_exhaustive_small(dut):
    """MAKEHINT: z in [-16, 16] against the boundary r-set on all three
    ps, negative r via x_signed, and y at the signed-range extremes."""
    for ps in PS_LIST:
        g2, alpha, m = GAMMA2[ps], ALPHA[ps], MM[ps]
        rs = boundaries(ps) + [(m - 1) * alpha + alpha // 2,
                               (m - 1) * alpha + alpha // 2 - 1]
        for z in range(-16, 17):
            for r in rs:
                got = await drive(dut, OP_MH, ps, 0, r, y=z)
                exp = (0, 0, ref.make_hint(z, r, g2))
                assert got == exp, \
                    "ps=%d mh z=%d r=%d: %s != %s" % (ps, z, r, got, exp)
        # negative r (x_signed): golden handles via % Q
        for z in range(-16, 17):
            for r in (-1, -2, -alpha // 2, -(Q - 1), -4096):
                got = await drive(dut, OP_MH, ps, 1, r, y=z)
                exp = (0, 0, ref.make_hint(z, r, g2))
                assert got == exp, \
                    "ps=%d mh z=%d r=%d(signed): %s != %s" % (ps, z, r, got, exp)
        # y extremes across the signed 23-bit range
        for r in (0, 1, alpha // 2, Q - 1, (m - 1) * alpha):
            for z in (2 ** 22 - 1, -(2 ** 22), 2 ** 13, -(2 ** 13),
                      4096, -4095, 100000, -100000):
                got = await drive(dut, OP_MH, ps, 0, r, y=z)
                exp = (0, 0, ref.make_hint(z, r, g2))
                assert got == exp, \
                    "ps=%d mh z=%d r=%d: %s != %s" % (ps, z, r, got, exp)


@cocotb.test(timeout_time=50, timeout_unit="ms")
async def test_reserved_and_prereduce(dut):
    """Reserved op codes drive all-zero outputs (no latches/X), and the
    unsigned path pre-reduces x in [q, 2^23) to its residue."""
    for op in (6, 7):
        got = await drive(dut, op, 44, 0, Q - 1)
        assert got == (0, 0, 0), "reserved op %d: %s" % (op, got)
    for extra in range(0, 64):
        got = await drive(dut, OP_DEC, 44, 0, Q + extra)
        exp = expect(OP_DEC, 44, 0, extra, 0)
        assert got == exp, \
            "prereduce x=%d: %s != %s" % (Q + extra, got, exp)
        got = await drive(dut, OP_CENTER, 44, 0, Q + extra)
        exp = expect(OP_CENTER, 44, 0, extra, 0)
        assert got == exp, \
            "prereduce center x=%d: %s != %s" % (Q + extra, got, exp)


@cocotb.test(timeout_time=200, timeout_unit="ms")
async def test_random(dut):
    """~50k random values (25k residues in [0,q), 25k signed values in
    [-2^22, 2^22), boundary values sprinkled in) through the full op
    matrix on all three parameter sets."""
    rng = random.Random(0x519E7)
    n_res, n_sgn = 25000, 25000
    vals = [(0, rng.randrange(Q)) for _ in range(n_res)]
    vals += [(1, rng.randrange(-(1 << 22), 1 << 22)) for _ in range(n_sgn)]
    ops = (OP_CENTER, OP_P2R, OP_DEC, OP_HI, OP_LO, OP_MH)
    count = 0
    for ps in PS_LIST:
        bset = boundaries(ps)
        for i, (xs, x) in enumerate(vals):
            if i % 97 == 0:  # sprinkle boundary values through the sweep
                xs, x = 0, rng.choice(bset)
            for op in ops:
                y = rng.randrange(-(1 << 22), 1 << 22) if op == OP_MH else 0
                got = await drive(dut, op, ps, xs, x, y)
                exp = expect(op, ps, xs, x, y)
                assert got == exp, \
                    "ps=%d op=%d x=%d (signed=%d) y=%d: %s != %s" % (
                        ps, op, x, xs, y, got, exp)
                count += 1
    assert count == 3 * len(vals) * len(ops), count
