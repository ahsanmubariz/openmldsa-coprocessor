"""cocotb testbench for rtl/core/ntt.v — unified ML-DSA NTT/INTT engine.

Checks:
  1. Every vector in vectors/ntt.json: inverse=0 vs .ntt, and inverse=1
     with input .intt_in vs .intt_out.
  2. >= 20 randomized polynomials (small-coefficient and full-range) vs
     model/mldsa_ref.py ntt()/intt().
  3. Round trip: intt(ntt(x)) == x mod q.
  4. Spot-check the zeta table in zetas.vh against vectors/ntt.json.
  5. Runtime <= 20000 cycles per transform (contract budget); cycle counts
     are printed for the perf record.

Sampling note: on Icarus, values read immediately after a RisingEdge
trigger reflect the state BEFORE that edge; all output sampling here uses
`await ReadOnly()` so reads see the settled post-edge values.
"""

import json
import os
import random
import re
import sys

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ReadOnly, RisingEdge

Q = 8380417
F_INV = 8347681
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
VEC_DIR = os.path.join(ROOT, "vectors")

sys.path.insert(0, os.path.join(ROOT, "model"))
import mldsa_ref  # noqa: E402  (ACVP-validated golden model)

_clock_task = None


async def run_transform(dut, coeffs, inverse):
    """Reset, start, stream 256 coeffs in, collect 256 results out.

    Returns (output_list, cycles). Asserts protocol-level behavior:
    done pulses one cycle after out_last and busy deasserts.
    """
    # cocotb kills background tasks at test boundaries, so (re)start the
    # clock whenever the previous task is gone
    global _clock_task
    if _clock_task is None or _clock_task.done():
        _clock_task = cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())
    dut.rst_n.value = 0
    dut.start.value = 0
    dut.inverse.value = inverse
    dut.coeff_in.value = 0
    dut.in_valid.value = 0
    dut.in_last.value = 0
    for _ in range(4):
        await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk)

    cycles = 0
    dut.start.value = 1
    await RisingEdge(dut.clk)
    cycles += 1
    dut.start.value = 0

    # input phase: 256 coefficients, one per cycle, in_last with the 256th
    for i, c in enumerate(coeffs):
        dut.coeff_in.value = c
        dut.in_valid.value = 1
        dut.in_last.value = 1 if i == 255 else 0
        await RisingEdge(dut.clk)
        cycles += 1
    dut.in_valid.value = 0
    dut.in_last.value = 0

    # output phase
    out = []
    while True:
        await RisingEdge(dut.clk)
        await ReadOnly()
        cycles += 1
        assert cycles < 20000, "transform exceeded the 20000-cycle budget"
        if dut.out_valid.value == 1:
            out.append(int(dut.coeff_out.value))
            if dut.out_last.value == 1:
                break
    assert len(out) == 256

    # done: 1-cycle pulse after the last out; busy low afterwards
    await RisingEdge(dut.clk)
    await ReadOnly()
    cycles += 1
    assert dut.done.value == 1, "done pulse missing after out_last"
    assert dut.busy.value == 0, "busy still high after done"
    await RisingEdge(dut.clk)
    await ReadOnly()
    assert dut.done.value == 0, "done is not a 1-cycle pulse"
    await RisingEdge(dut.clk)  # exit ReadOnly for the next transform
    return out, cycles


def load_vectors():
    with open(os.path.join(VEC_DIR, "ntt.json")) as f:
        return json.load(f)


@cocotb.test()
async def test_json_vectors(dut):
    """All vectors/ntt.json entries, both directions."""
    data = load_vectors()
    vecs = data["vecs"]
    assert len(vecs) > 0
    cycles_f = cycles_i = 0
    for idx, v in enumerate(vecs):
        got, cycles_f = await run_transform(dut, v["in"], 0)
        assert got == v["ntt"], f"vec {idx} forward NTT mismatch"
        got, cycles_i = await run_transform(dut, v["intt_in"], 1)
        assert got == v["intt_out"], f"vec {idx} inverse NTT mismatch"
    print(f"NTT cycles: {cycles_f}, INTT cycles: {cycles_i}")


@cocotb.test()
async def test_random_polys(dut):
    ">= 20 random polys (small-coefficient and full-range) vs golden model."
    rng = random.Random(0xFEED)
    small = [0, 1, 2, 3, 4, Q - 1, Q - 2, Q - 3, Q - 4]
    cycles_f = cycles_i = 0
    for t in range(24):
        if t % 2 == 0:
            coeffs = [rng.choice(small) for _ in range(256)]
        else:
            coeffs = [rng.randrange(Q) for _ in range(256)]
        got, cycles_f = await run_transform(dut, coeffs, 0)
        assert got == mldsa_ref.ntt(coeffs), f"random poly {t} forward mismatch"
        got, cycles_i = await run_transform(dut, coeffs, 1)
        assert got == mldsa_ref.intt(coeffs), f"random poly {t} inverse mismatch"
    print(f"random NTT cycles: {cycles_f}, random INTT cycles: {cycles_i}")


@cocotb.test()
async def test_roundtrip(dut):
    "intt(ntt(x)) == x mod q for random inputs."
    rng = random.Random(0xC0FFEE)
    for t in range(5):
        coeffs = [rng.randrange(Q) for _ in range(256)]
        fwd, _ = await run_transform(dut, coeffs, 0)
        inv, _ = await run_transform(dut, fwd, 1)
        assert inv == [c % Q for c in coeffs], f"round trip {t} mismatch"


@cocotb.test()
async def test_zeta_table_spotcheck(dut):
    """zetas.vh table matches the zeta list in vectors/ntt.json."""
    data = load_vectors()
    with open(os.path.join(ROOT, "rtl", "core", "zetas.vh")) as f:
        src = f.read()
    table = {
        int(m): int(z)
        for m, z in re.findall(r"8'd(\d+):\s*z\s*=\s*23'd(\d+);", src)
    }
    assert len(table) == 256, f"parsed {len(table)} zeta entries"
    zs = data["zetas"]
    for m in (1, 2, 127, 128, 254, 255):
        assert table[m] == zs[m], f"zetas.vh[{m}]={table[m]} != json {zs[m]}"
    # neg_zeta_of(m) = q - zeta_of(m) for m != 0
    assert (Q - table[1]) % Q == (Q - zs[1]) % Q