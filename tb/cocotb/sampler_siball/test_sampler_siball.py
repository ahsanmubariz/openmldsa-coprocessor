"""cocotb testbench for sampler_siball (ML-DSA SampleInBall, FIPS 204 Alg 29).

Replays every vector in vectors/sampler_siball.json (all ps values) plus
randomized seeds. Byte streams are generated in-test with hashlib.shake_256
(H = SHAKE256); expected coefficients come from the vector file (cross-checked
against model/mldsa_ref.py) and from the model for random cases.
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

# Expected consumption ~8 + ~90 bytes worst case; 8192 is a huge margin.
STREAM_LEN = 8192


def load_vectors():
    path = os.path.join(REPO, "vectors", "sampler_siball.json")
    with open(path) as f:
        return json.load(f)


def to_signed(v, width):
    return v - (1 << width) if v >> (width - 1) else v


async def reset_dut(dut):
    dut.rst_n.value = 0
    dut.start.value = 0
    dut.byte_valid.value = 0
    dut.byte_in.value = 0
    dut.tau.value = 0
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


async def run_case(dut, tau, stream, expected):
    dut.tau.value = tau
    feed = cocotb.start_soon(feed_stream(dut, stream))
    await RisingEdge(dut.clk)
    dut.start.value = 1
    await RisingEdge(dut.clk)
    dut.start.value = 0

    coeffs = []
    while True:
        await RisingEdge(dut.clk)
        if int(dut.coeff_valid.value) == 1:
            coeffs.append(to_signed(int(dut.coeff_out.value), 3))
            if int(dut.coeff_last.value) == 1:
                break
    feed.cancel()

    assert len(coeffs) == len(expected), (
        "coeff count %d != expected %d" % (len(coeffs), len(expected)))
    assert coeffs == expected, "coefficient mismatch"
    assert sum(1 for c in coeffs if c != 0) == tau, "wrong Hamming weight"
    assert all(c in (-1, 0, 1) for c in coeffs), "coefficient out of range"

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
    pss = set()
    for vi, vec in enumerate(vecs):
        seed = bytes.fromhex(vec["seed"])
        ps = vec["ps"]
        tau = vec["tau"]
        pss.add(ps)
        assert tau == mldsa_ref.PARAMS[ps]["tau"]
        expected = vec["coeffs"]
        # cross-check the vector against the golden model
        assert expected == mldsa_ref.sample_in_ball(seed, ps), \
            "vector %d disagrees with model" % vi
        stream = hashlib.shake_256(seed).digest(STREAM_LEN)
        await reset_dut(dut)
        await run_case(dut, tau, stream, expected)
    assert pss == {44, 65, 87}, "vector file should cover all ps values"


@cocotb.test(timeout_time=50, timeout_unit="ms")
async def test_random_seeds(dut):
    cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())
    rng = random.Random(0x518A)
    for _ in range(12):
        seed = rng.randbytes(32)
        for ps in (44, 65, 87):
            expected = mldsa_ref.sample_in_ball(seed, ps)
            stream = hashlib.shake_256(seed).digest(STREAM_LEN)
            await reset_dut(dut)
            await run_case(dut, mldsa_ref.PARAMS[ps]["tau"], stream, expected)