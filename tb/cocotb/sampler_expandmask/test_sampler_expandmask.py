"""cocotb testbench for sampler_expandmask (ML-DSA ExpandMask, FIPS 204
Algorithm 34 per model/mldsa_ref.py::expand_mask).

Vectors are generated in-test from the golden model (house pattern):
- random rho_dd = SHAKE256(K || rnd || mu, 64) (the exact construction of
  mldsa_ref's sign path) with kappa in {0, l, 2l, 3l, ...} plus large random
  values, across all three parameter sets (44/65/87);
- LE16 wrap cases (kappa + r crossing 2^16, as int_to_bytes(x, 2) wraps);
- output-range extreme cases derived from the golden: z = 0 -> y = gamma1
  (zero bytes) and z = 2^c - 1 -> y = -gamma1 + 1 (0xFF bytes), plus mixed
  extreme/near-extreme streams packed with mldsa_ref.bit_pack (the exact
  inverse of the golden's bit_unpack).

Per polynomial r the byte stream is SHAKE256(rho_dd || LE16(kappa + r))
truncated to 32*c bytes (c = 18 for gamma1 = 2^17, c = 20 for gamma1 =
2^19), concatenated over r = 0..l-1. Expected coefficients come from
mldsa_ref.expand_mask. The testbench also checks poly_kappa (kappa + r,
mod 2^16) at every accepted byte and the total byte consumption
l * 32 * c per run.
"""

import hashlib
import os
import random
import sys

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge, ReadOnly

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "model"))
import mldsa_ref  # noqa: E402

# ps_sel encoding of rtl/core/sampler_expandmask.v
PS_SEL = {44: 0, 65: 1, 87: 2}


def params_of(ps):
    p = mldsa_ref.PARAMS[ps]
    g1, l = p["gamma1"], p["l"]
    c = 1 + (g1 - 1).bit_length()  # == bitlen(2*gamma1 - 1)
    return g1, l, c, 32 * c        # bytes per polynomial


def mask_stream(rho_dd, kappa, ps):
    """Concatenated per-poly SHAKE256(rho_dd || LE16(kappa+r)) streams.

    LE16 wraps mod 2^16 exactly like the model's int_to_bytes(x, 2).
    """
    _, l, c, bpp = params_of(ps)
    return b"".join(
        hashlib.shake_256(
            rho_dd + ((kappa + r) % 65536).to_bytes(2, "little")
        ).digest(bpp)
        for r in range(l)
    )


def to_signed(v, width):
    return v - (1 << width) if v >> (width - 1) else v


async def reset_dut(dut):
    dut.rst_n.value = 0
    dut.start.value = 0
    dut.byte_valid.value = 0
    dut.byte_in.value = 0
    dut.kappa.value = 0
    dut.ps_sel.value = 0
    for _ in range(4):
        await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk)


async def feed_stream(dut, stream, kappa, bytes_pp):
    """Present stream bytes one per cycle; hold byte_valid until accepted.

    A byte is consumed exactly at an edge where byte_valid && byte_ready are
    both high before the edge; byte_ready is checked in the ReadOnly region.
    At every accepted byte, poly_kappa must equal (kappa + poly index) mod
    2^16 for the polynomial that byte belongs to.
    """
    i = 0
    n = len(stream)
    while i < n:
        dut.byte_in.value = stream[i]
        dut.byte_valid.value = 1
        while True:
            await ReadOnly()
            if int(dut.byte_ready.value) == 1:
                got = int(dut.poly_kappa.value)
                want = (kappa + i // bytes_pp) & 0xFFFF
                assert got == want, (
                    "poly_kappa %d != %d at byte %d (poly %d)"
                    % (got, want, i, i // bytes_pp))
                await RisingEdge(dut.clk)  # consumed at this edge
                i += 1
                break
            await RisingEdge(dut.clk)
    dut.byte_valid.value = 0
    return n


async def run_case(dut, ps, kappa, stream, expected):
    g1, l, c, bpp = params_of(ps)
    assert len(stream) == l * bpp, (
        "stream %d bytes != l*32*c = %d" % (len(stream), l * bpp))

    dut.ps_sel.value = PS_SEL[ps]
    dut.kappa.value = kappa

    feed = cocotb.start_soon(feed_stream(dut, stream, kappa, bpp))
    await RisingEdge(dut.clk)
    dut.start.value = 1
    await RisingEdge(dut.clk)
    dut.start.value = 0

    coeffs = []
    while True:
        await RisingEdge(dut.clk)
        if int(dut.coeff_valid.value) == 1:
            coeffs.append(to_signed(int(dut.coeff_out.value), 23))
            if int(dut.coeff_last.value) == 1:
                break
    feed.cancel()

    assert len(coeffs) == len(expected), (
        "coeff count %d != expected %d" % (len(coeffs), len(expected)))
    assert coeffs == expected, "coefficient mismatch (ps=%d kappa=%d)" % (ps, kappa)
    assert all(-g1 + 1 <= v <= g1 for v in coeffs), "coefficient out of range"

    done_seen = False
    for _ in range(16):
        await RisingEdge(dut.clk)
        if int(dut.done.value) == 1:
            done_seen = True
            break
    assert done_seen, "done pulse never observed"
    assert int(dut.busy.value) == 0, "busy still high after done"


def flatten(polys):
    return [v for poly in polys for v in poly]


@cocotb.test(timeout_time=100, timeout_unit="ms")
async def test_random_kappa_iterations(dut):
    """Random rho_dd = SHAKE256(K||rnd||mu, 64), kappa in {0, l, 2l, 3l}
    plus one large random kappa, for all three parameter sets."""
    cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())
    rng = random.Random(0xE7A4)
    for ps in (44, 65, 87):
        l = mldsa_ref.PARAMS[ps]["l"]
        K = rng.randbytes(32)
        rnd = rng.randbytes(32)
        mu = rng.randbytes(32)
        rho_dd = mldsa_ref.shake256(K + rnd + mu, 64)
        assert len(rho_dd) == 64
        for kappa in (0, l, 2 * l, 3 * l, rng.randrange(0, 65536)):
            expected = flatten(mldsa_ref.expand_mask(rho_dd, kappa, ps))
            stream = mask_stream(rho_dd, kappa, ps)
            await reset_dut(dut)
            await run_case(dut, ps, kappa, stream, expected)


@cocotb.test(timeout_time=100, timeout_unit="ms")
async def test_kappa_le16_wrap(dut):
    """kappa + r crosses 2^16: the LE16 seed suffix wraps mod 2^16 exactly
    like the golden's int_to_bytes(x, 2); poly_kappa must wrap identically."""
    cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())
    rng = random.Random(0xF10B)
    for ps in (44, 65, 87):
        rho_dd = rng.randbytes(64)
        for kappa in (0xFFFE, 0xFFFF, 0xFFF0):
            expected = flatten(mldsa_ref.expand_mask(rho_dd, kappa, ps))
            stream = mask_stream(rho_dd, kappa, ps)
            await reset_dut(dut)
            await run_case(dut, ps, kappa, stream, expected)


@cocotb.test(timeout_time=100, timeout_unit="ms")
async def test_range_extremes(dut):
    """Output-range extremes derived from the golden, not guessed:

    - z = 0       -> y = gamma1        (all-zero chunk bytes)
    - z = 2^c - 1 -> y = -gamma1 + 1   (all-0xFF chunk bytes)
    - mixed exact/near-extreme patterns packed with the golden's own
      bit_pack (exact inverse of bit_unpack), pattern rotated per poly so
      extremes land on the first/middle/last coefficient of every poly.

    Cross-checks that bit_pack of the extremes reproduces the 0x00/0xFF
    byte patterns, tying the synthetic streams to the golden's packing.
    """
    cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())
    for ps in (44, 65, 87):
        g1, l, c, bpp = params_of(ps)
        # golden-consistency of the synthetic byte patterns
        assert mldsa_ref.bit_pack([g1] * 256, g1 - 1, g1) == b"\x00" * bpp
        assert mldsa_ref.bit_pack([-g1 + 1] * 256, g1 - 1, g1) == b"\xff" * bpp

        # every coefficient at the max: y = gamma1
        await reset_dut(dut)
        await run_case(dut, ps, 0, b"\x00" * (l * bpp), [g1] * (l * 256))

        # every coefficient at the min: y = -gamma1 + 1
        await reset_dut(dut)
        await run_case(dut, ps, 0, b"\xff" * (l * bpp), [-g1 + 1] * (l * 256))

        # mixed exact/near-extremes, rotated per poly
        polys = []
        for r in range(l):
            tgt = []
            for i in range(256):
                k = (i + r) % 4
                if k == 0:
                    tgt.append(g1)        # z = 0
                elif k == 1:
                    tgt.append(-g1 + 1)   # z = 2^c - 1
                elif k == 2:
                    tgt.append(g1 - 1)    # z = 1
                else:
                    tgt.append(-g1 + 2)   # z = 2^c - 2
            polys.append(tgt)
        stream = b"".join(mldsa_ref.bit_pack(p, g1 - 1, g1) for p in polys)
        await reset_dut(dut)
        await run_case(dut, ps, 0, stream, flatten(polys))