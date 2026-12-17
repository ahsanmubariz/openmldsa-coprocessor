"""cocotb testbench for sampler_mask (ML-DSA ExpandMask, FIPS 204 Alg 34).

Replays every vector in vectors/sampler_mask.json (all ps values) plus
randomized (seed, kappa, ps) cases. Per polynomial r the byte stream is
SHAKE256(seed || LE16(kappa + r)) truncated to 32*c bytes (c = 18 for
gamma1=2^17, c = 20 for gamma1=2^19), concatenated over r = 0..l-1.
Expected coefficients come from model/mldsa_ref.py for random cases and from
the vector file (cross-checked against the model) for fixed vectors.
"""

import hashlib
import json
import os
import random
import sys

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge, ReadOnly

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "model"))
import mldsa_ref  # noqa: E402


def load_vectors():
    path = os.path.join(REPO, "vectors", "sampler_mask.json")
    with open(path) as f:
        return json.load(f)


def to_signed(v, width):
    return v - (1 << width) if v >> (width - 1) else v


def mask_stream(seed, kappa, gamma1, num_polys):
    """Concatenated per-poly SHAKE256(seed || LE16(kappa+r)) streams.

    LE16 wraps mod 2^16 exactly like the model's int_to_bytes(x, 2).
    """
    c = 1 + (gamma1 - 1).bit_length()
    return b"".join(
        hashlib.shake_256(seed + ((kappa + r) % 65536).to_bytes(2, "little")).digest(32 * c)
        for r in range(num_polys)
    )


async def reset_dut(dut):
    dut.rst_n.value = 0
    dut.start.value = 0
    dut.byte_valid.value = 0
    dut.byte_in.value = 0
    dut.kappa.value = 0
    dut.gamma1_19.value = 0
    dut.num_polys.value = 0
    for _ in range(4):
        await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk)


async def feed_stream(dut, stream):
    """Present stream bytes one per cycle; hold byte_valid until accepted.

    A byte is consumed exactly at an edge where byte_valid && byte_ready are
    both high before the edge; byte_ready is checked in the ReadOnly region.
    """
    i = 0
    n = len(stream)
    while i < n:
        dut.byte_in.value = stream[i]
        dut.byte_valid.value = 1
        while True:
            await ReadOnly()
            if int(dut.byte_ready.value) == 1:
                await RisingEdge(dut.clk)  # consumed at this edge
                i += 1
                break
            await RisingEdge(dut.clk)
    dut.byte_valid.value = 0


async def run_case(dut, kappa, gamma1, num_polys, stream, expected):
    dut.kappa.value = kappa
    dut.gamma1_19.value = 1 if gamma1 == 2 ** 19 else 0
    dut.num_polys.value = num_polys

    feed = cocotb.start_soon(feed_stream(dut, stream))
    await RisingEdge(dut.clk)
    dut.start.value = 1
    await RisingEdge(dut.clk)
    dut.start.value = 0

    coeffs = []
    while True:
        await RisingEdge(dut.clk)
        if int(dut.coeff_valid.value) == 1:
            coeffs.append(to_signed(int(dut.coeff_out.value), 22))
            if int(dut.coeff_last.value) == 1:
                break
    feed.cancel()

    assert len(coeffs) == len(expected), (
        "coeff count %d != expected %d" % (len(coeffs), len(expected)))
    assert coeffs == expected, "coefficient mismatch"
    assert all(-gamma1 + 1 <= c <= gamma1 for c in coeffs), "coefficient range"

    done_seen = False
    for _ in range(16):
        await RisingEdge(dut.clk)
        if int(dut.done.value) == 1:
            done_seen = True
            break
    assert done_seen, "done pulse never observed"
    assert int(dut.busy.value) == 0, "busy still high after done"


@cocotb.test(timeout_time=100, timeout_unit="ms")
async def test_vectors(dut):
    cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())
    vecs = load_vectors()
    assert len(vecs) >= 1
    pss = set()
    for vi, vec in enumerate(vecs):
        seed = bytes.fromhex(vec["seed"])
        kappa = vec["kappa"]
        ps = vec["ps"]
        gamma1 = vec["gamma1"]
        pss.add(ps)
        polys = vec["y"]
        expected = [c for poly in polys for c in poly]
        # cross-check the vector against the golden model
        assert expected == [c for poly in mldsa_ref.expand_mask(seed, kappa, ps)
                            for c in poly], "vector %d disagrees with model" % vi
        stream = mask_stream(seed, kappa, gamma1, len(polys))
        await reset_dut(dut)
        await run_case(dut, kappa, gamma1, len(polys), stream, expected)
    assert pss == {44, 65, 87}, "vector file should cover all ps values"


@cocotb.test(timeout_time=100, timeout_unit="ms")
async def test_random_cases(dut):
    cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())
    rng = random.Random(0xFA11)
    for _ in range(12):
        seed = rng.randbytes(64)
        ps = rng.choice([44, 65, 87])
        kappa = rng.randrange(0, 65536)
        gamma1 = mldsa_ref.PARAMS[ps]["gamma1"]
        num_polys = mldsa_ref.PARAMS[ps]["l"]
        expected = [c for poly in mldsa_ref.expand_mask(seed, kappa, ps)
                    for c in poly]
        stream = mask_stream(seed, kappa, gamma1, num_polys)
        await reset_dut(dut)
        await run_case(dut, kappa, gamma1, num_polys, stream, expected)