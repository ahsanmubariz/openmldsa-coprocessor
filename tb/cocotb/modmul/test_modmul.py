"""cocotb testbench for rtl/core/modmul.v — pipelined (a*b) mod q multiplier.

Checks:
  1. Exact LATENCY alignment: out_valid appears exactly 5 cycles after the
     cycle in which valid was presented (single-pair test).
  2. Every vector in vectors/modmul.json, driven back-to-back one pair per
     cycle; the j-th out_valid pulse must carry pair j's product (driver and
     monitor run as parallel coroutines over the same clock edges).
  3. >= 200 randomized pairs with (a*b) % q computed in-test.

Sampling note: on Icarus, values read immediately after a RisingEdge
trigger reflect the state BEFORE that edge; all output sampling here uses
`await ReadOnly()` so reads see the settled post-edge values. Awaiting
ReadOnly also forbids writes until the next trigger, so stimulus is driven
by a separate coroutine (writes right after an edge trigger apply in time
for the following edge).
"""

import json
import os
import random

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ReadOnly, RisingEdge

Q = 8380417
LATENCY = 5
VEC_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "..", "vectors")

_clock_task = None


async def reset(dut):
    # cocotb kills background tasks at test boundaries, so (re)start the
    # clock whenever the previous task is gone
    global _clock_task
    if _clock_task is None or _clock_task.done():
        _clock_task = cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())
    dut.rst_n.value = 0
    dut.valid.value = 0
    dut.a.value = 0
    dut.b.value = 0
    for _ in range(4):
        await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk)


def load_cases():
    with open(os.path.join(VEC_DIR, "modmul.json")) as f:
        cases = json.load(f)
    out = [{"a": c["a"], "b": c["b"], "expect": c["expect"]} for c in cases]
    # randomized pairs beyond the fixed vectors
    rng = random.Random(0x0D5A)
    for _ in range(250):
        a = rng.randrange(Q)
        b = rng.randrange(Q)
        out.append({"a": a, "b": b, "expect": (a * b) % Q})
    return out


@cocotb.test()
async def test_latency_single_pair(dut):
    """Single-cycle valid pulse: out_valid exactly LATENCY edges later."""
    await reset(dut)

    a, b = Q - 1, Q - 1  # (q-1)^2 mod q = 1
    ov_seen = []
    prod = None

    async def driver():
        # one-cycle valid pulse, then idle
        dut.valid.value = 1
        dut.a.value = a
        dut.b.value = b
        await RisingEdge(dut.clk)
        dut.valid.value = 0
        for _ in range(8):
            await RisingEdge(dut.clk)

    async def monitor():
        nonlocal prod
        for i in range(1, 12):
            await RisingEdge(dut.clk)
            await ReadOnly()
            if dut.out_valid.value == 1:
                ov_seen.append(i)
                prod = int(dut.product.value)
                return
        await RisingEdge(dut.clk)

    drv = cocotb.start_soon(driver())
    mon = cocotb.start_soon(monitor())
    await drv
    await mon
    await RisingEdge(dut.clk)  # exit ReadOnly for the next test

    assert ov_seen == [LATENCY], (
        f"out_valid pulses at iterations {ov_seen}, expected [{LATENCY}]"
    )
    assert prod == (a * b) % Q, "wrong product"


@cocotb.test()
async def test_backtoback_vectors_and_random(dut):
    """One pair per cycle: exact alignment + every product correct."""
    await reset(dut)

    cases = load_cases()
    n = len(cases)

    async def driver():
        for k in range(n):
            dut.valid.value = 1
            dut.a.value = cases[k]["a"]
            dut.b.value = cases[k]["b"]
            await RisingEdge(dut.clk)
        dut.valid.value = 0
        for _ in range(8):
            await RisingEdge(dut.clk)

    async def monitor():
        results = []
        for _ in range(n + 8):
            await RisingEdge(dut.clk)
            await ReadOnly()
            if dut.out_valid.value == 1:
                results.append(int(dut.product.value))
        await RisingEdge(dut.clk)  # exit ReadOnly
        return results

    drv = cocotb.start_soon(driver())
    results = await monitor()
    await drv

    assert len(results) == n, (
        f"expected {n} out_valid pulses, saw {len(results)}"
    )
    # driver drives case k during the cycle after monitor iteration k-1 and
    # the DUT captures it at the next edge; the monitor's j-th sample edge
    # (0-based) is the edge right after case j's capture edge, so pulse j
    # must equal case j. Any constant drift would misalign products here.
    for j, prod in enumerate(results):
        assert prod == cases[j]["expect"], (
            f"pulse {j}: a={cases[j]['a']} b={cases[j]['b']} got {prod}, "
            f"expected {cases[j]['expect']}"
        )