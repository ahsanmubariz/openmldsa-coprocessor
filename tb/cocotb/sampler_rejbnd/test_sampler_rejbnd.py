"""cocotb testbench for sampler_rejbnd (ML-DSA RejBoundedPoly, FIPS 204 Alg 31).

Replays every vector in vectors/sampler_rejbnd.json (both eta values) plus
randomized seeds for eta=2 and eta=4. Byte streams are generated in-test
with hashlib.shake_256 (H = SHAKE256); expected coefficients for random
cases come from model/mldsa_ref.py.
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

# Expected consumption: ~137 B (eta=2) / ~228 B (eta=4); 8192 is huge margin.
STREAM_LEN = 8192


def load_vectors():
    path = os.path.join(REPO, "vectors", "sampler_rejbnd.json")
    with open(path) as f:
        return json.load(f)


def to_signed(v, width):
    return v - (1 << width) if v >> (width - 1) else v


async def reset_dut(dut):
    dut.rst_n.value = 0
    dut.start.value = 0
    dut.byte_valid.value = 0
    dut.byte_in.value = 0
    dut.eta4.value = 0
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


async def run_case(dut, eta, stream, expected):
    dut.eta4.value = 1 if eta == 4 else 0
    feed = cocotb.start_soon(feed_stream(dut, stream))
    await RisingEdge(dut.clk)
    dut.start.value = 1
    await RisingEdge(dut.clk)
    dut.start.value = 0

    coeffs = []
    while True:
        await RisingEdge(dut.clk)
        if int(dut.coeff_valid.value) == 1:
            coeffs.append(to_signed(int(dut.coeff_out.value), 8))
            if int(dut.coeff_last.value) == 1:
                break
    feed.cancel()

    assert len(coeffs) == len(expected), (
        "coeff count %d != expected %d" % (len(coeffs), len(expected)))
    assert coeffs == expected, "coefficient mismatch"
    assert all(-eta <= c <= eta for c in coeffs), "coefficient out of range"

    done_seen = False
    for _ in range(16):
        await RisingEdge(dut.clk)
        if int(dut.done.value) == 1:
            done_seen = True
            break
    assert done_seen, "done pulse never observed"
    assert int(dut.busy.value) == 0, "busy still high after done"


@cocotb.test(timeout_time=50, timeout_unit="ms")
async def test_vectors(dut):
    cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())
    vecs = load_vectors()
    assert len(vecs) >= 1
    etas = set()
    for vi, vec in enumerate(vecs):
        seed = bytes.fromhex(vec["seed"])
        assert len(seed) == 66
        eta = vec["eta"]
        etas.add(eta)
        expected = vec["coeffs"]
        # cross-check the vector against the golden model
        assert expected == mldsa_ref.rej_bounded_poly(seed, eta), \
            "vector %d disagrees with model" % vi
        stream = hashlib.shake_256(seed).digest(STREAM_LEN)
        await reset_dut(dut)
        await run_case(dut, eta, stream, expected)
    assert etas == {2, 4}, "vector file should cover both eta values"


@cocotb.test(timeout_time=50, timeout_unit="ms")
async def test_random_seeds(dut):
    cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())
    rng = random.Random(0xB0B2)
    for _ in range(12):
        seed = rng.randbytes(66)
        for eta in (2, 4):
            expected = mldsa_ref.rej_bounded_poly(seed, eta)
            stream = hashlib.shake_256(seed).digest(STREAM_LEN)
            await reset_dut(dut)
            await run_case(dut, eta, stream, expected)