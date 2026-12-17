"""cocotb testbench for sampler_rejntt (ML-DSA RejNTTPoly, FIPS 204 Alg 30).

Replays every vector in vectors/sampler_rejntt.json plus randomized seeds.
Byte streams are generated in-test with hashlib.shake_128 (matching the
golden model's G = SHAKE128 squeeze); expected coefficients for random cases
come from model/mldsa_ref.py.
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

Q = 8380417
# Expected consumption ~257 draws (~771 bytes); 4096 leaves huge tail margin.
STREAM_LEN = 4096


def load_vectors():
    path = os.path.join(REPO, "vectors", "sampler_rejntt.json")
    with open(path) as f:
        return json.load(f)


async def reset_dut(dut):
    dut.rst_n.value = 0
    dut.start.value = 0
    dut.byte_valid.value = 0
    dut.byte_in.value = 0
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


async def run_case(dut, stream, expected):
    feed = cocotb.start_soon(feed_stream(dut, stream))
    await RisingEdge(dut.clk)
    dut.start.value = 1
    await RisingEdge(dut.clk)
    dut.start.value = 0

    coeffs = []
    while True:
        await RisingEdge(dut.clk)
        if int(dut.coeff_valid.value) == 1:
            coeffs.append(int(dut.coeff_out.value))
            if int(dut.coeff_last.value) == 1:
                break
    feed.cancel()

    assert len(coeffs) == len(expected), (
        "coeff count %d != expected %d" % (len(coeffs), len(expected)))
    assert coeffs == expected, "coefficient mismatch"
    assert all(c < Q for c in coeffs), "coefficient >= q"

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
    for vi, vec in enumerate(vecs):
        seed = bytes.fromhex(vec["seed"])
        assert len(seed) == 34
        expected = vec["coeffs"]
        # cross-check the vector against the golden model
        assert expected == mldsa_ref.rej_ntt_poly(seed), \
            "vector %d disagrees with model" % vi
        stream = hashlib.shake_128(seed).digest(STREAM_LEN)
        await reset_dut(dut)
        await run_case(dut, stream, expected)


@cocotb.test(timeout_time=50, timeout_unit="ms")
async def test_random_seeds(dut):
    cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())
    rng = random.Random(0x5A17)
    for _ in range(12):
        seed = rng.randbytes(34)
        expected = mldsa_ref.rej_ntt_poly(seed)
        stream = hashlib.shake_128(seed).digest(STREAM_LEN)
        await reset_dut(dut)
        await run_case(dut, stream, expected)