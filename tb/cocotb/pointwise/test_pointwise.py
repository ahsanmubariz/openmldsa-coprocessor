"""cocotb testbench for rtl/core/pointwise.v — NTT-domain pointwise ops.

Checks:
  1. Every vector in vectors/pointwise.json, driven as single-pair streams.
  2. Randomized streams: >= 100 pairs per op (all 9 ops; decompose-family
     ops exercised with both gamma2_sel values), expectations from
     model/mldsa_ref.py.
  3. Fixed uniform latency: the out_valid offset measured per (op, gsel)
     must be identical across all of them.
"""

import json
import os
import random
import sys

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge, ReadOnly, NextTimeStep

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "model"))
import mldsa_ref as ref  # noqa: E402

Q = 8380417
VEC_DIR = os.path.join(REPO, "vectors")

OP_ADD, OP_SUB, OP_MUL, OP_P2R, OP_DEC, OP_HI, OP_LO, OP_MH, OP_UH = range(9)

_clock_task = None


async def reset(dut):
    # cocotb 2.x kills background tasks at test boundaries, so the clock
    # must be (re)started whenever the previous task is gone — a plain
    # "started once" boolean leaves later tests without a clock.
    global _clock_task
    if _clock_task is None or _clock_task.done():
        _clock_task = cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())
    dut.rst_n.value = 0
    dut.start.value = 0
    dut.in_valid.value = 0
    dut.in_last.value = 0
    dut.op.value = 0
    dut.gamma2_sel.value = 0
    dut.a.value = 0
    dut.b.value = 0
    for _ in range(4):
        await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk)


def signed23(v):
    v &= (1 << 23) - 1
    return v - (1 << 23) if v >> 22 else v


async def run_stream(dut, op, gsel, pairs):
    """Drive one stream of (a, b) pairs; return (results, first_out_edge)
    where results are (r_out, r0_out signed, h_out) tuples in order."""
    n = len(pairs)
    dut.op.value = op
    dut.gamma2_sel.value = gsel
    dut.start.value = 1
    dut.in_valid.value = 0
    dut.in_last.value = 0
    await RisingEdge(dut.clk)
    dut.start.value = 0

    collected = []
    done_count = 0
    first_ov = None
    for k in range(n + 12):
        if k < n:
            dut.a.value = pairs[k][0]
            dut.b.value = pairs[k][1]
            dut.in_valid.value = 1
            dut.in_last.value = 1 if k == n - 1 else 0
        else:
            dut.in_valid.value = 0
            dut.in_last.value = 0
        await RisingEdge(dut.clk)
        await ReadOnly()       # settled post-edge values (Icarus NBA)
        if dut.out_valid.value == 1:
            if first_ov is None:
                first_ov = k
            r = int(dut.r_out.value)
            r0 = signed23(int(dut.r0_out.value))
            h = int(dut.h_out.value)
            collected.append((r, r0, h))
        if dut.done.value == 1:
            done_count += 1
        await NextTimeStep()   # writable again for the next drive
    assert done_count == 1, "done pulsed %d times, expected 1" % done_count
    assert len(collected) == n, \
        "got %d results, expected %d" % (len(collected), n)
    return collected, first_ov


def expect_pair(op, a, b, gamma2):
    """Reference expectation tuple (r, r0, h) for one (a, b) pair."""
    if op == OP_ADD:
        return ((a + b) % Q, 0, 0)
    if op == OP_SUB:
        return ((a - b) % Q, 0, 0)
    if op == OP_MUL:
        return (a * b % Q, 0, 0)
    if op == OP_P2R:
        r1, r0 = ref.power2_round(a)
        return (r1, r0, 0)
    if op == OP_DEC:
        r1, r0 = ref.decompose(a, gamma2)
        return (r1, r0, 0)
    if op == OP_HI:
        return (ref.high_bits(a, gamma2), 0, 0)
    if op == OP_LO:
        return (0, ref.low_bits(a, gamma2), 0)
    if op == OP_MH:  # a is signed z
        return (0, 0, ref.make_hint(signed23(a), b, gamma2))
    if op == OP_UH:  # a bit 0 is h
        return (ref.use_hint(a & 1, b, gamma2), 0, 0)
    raise AssertionError("bad op")


@cocotb.test()
async def test_vectors(dut):
    await reset(dut)
    with open(os.path.join(VEC_DIR, "pointwise.json")) as f:
        vecs = json.load(f)
    for v in vecs:
        op_name = v["op"]
        gamma2 = v.get("gamma2", 95232)
        gsel = 0 if gamma2 == 95232 else 1
        if op_name in ("add", "sub", "mul"):
            op = {"add": OP_ADD, "sub": OP_SUB, "mul": OP_MUL}[op_name]
            pairs = [(v["a"], v["b"])]
        elif op_name == "power2_round":
            op, pairs = OP_P2R, [(v["a"], 0)]
        elif op_name == "decompose":
            op, pairs = OP_DEC, [(v["a"], 0)]
        elif op_name == "make_hint":
            op = OP_MH
            pairs = [(v["z"] & ((1 << 23) - 1), v["r"])]
        elif op_name == "use_hint":
            op, pairs = OP_UH, [(v["h"], v["r"])]
        else:
            raise AssertionError("unknown vector op " + op_name)
        outs, _ = await run_stream(dut, op, gsel, pairs)
        exp = expect_pair(op, pairs[0][0], pairs[0][1], gamma2)
        assert outs[0] == exp, \
            "%s vector %s: got %s, expected %s" % (op_name, v, outs[0], exp)


@cocotb.test()
async def test_random_streams(dut):
    await reset(dut)
    rng = random.Random(0xBEEF)
    latencies = {}
    ops = [OP_ADD, OP_SUB, OP_MUL, OP_P2R, OP_DEC, OP_HI, OP_LO, OP_MH, OP_UH]
    gsels = {OP_P2R: (0,), OP_DEC: (0, 1), OP_HI: (0, 1), OP_LO: (0, 1),
             OP_MH: (0, 1), OP_UH: (0, 1)}
    for op in ops:
        for gsel in gsels.get(op, (0,)):
            gamma2 = 95232 if gsel == 0 else 261888
            pairs = []
            for _ in range(120):
                kind = rng.randrange(7)
                if kind == 0:
                    a, b = rng.randrange(Q), rng.randrange(Q)
                elif kind == 1:
                    a = rng.choice([0, 1, Q - 1, Q - 2])
                    b = rng.randrange(Q)
                elif kind == 2:
                    a = rng.randrange(Q)
                    b = rng.choice([0, 1, Q - 1])
                elif kind == 3 and op in (OP_DEC, OP_HI, OP_LO, OP_MH, OP_UH):
                    # decompose boundaries: alpha*j, alpha*j+-1, q-1
                    alpha = 2 * gamma2
                    m = (Q - 1) // alpha
                    j = rng.randrange(m)
                    a = (alpha * j + rng.choice([0, 1, alpha - 1, alpha,
                                                 Q - 1])) % Q
                    b = rng.randrange(Q)
                elif kind == 4 and op == OP_P2R:
                    a = rng.choice([4095, 4096, 4097, 8191, 8192, 8193,
                                    Q - 4096, Q - 1])
                    b = 0
                elif kind == 5 and op == OP_MH:
                    a = rng.choice([0, 1, -1, 4096, -4096, 100000, -100000,
                                    2 ** 22 - 1, -(2 ** 22)]) & ((1 << 23) - 1)
                    b = rng.randrange(Q)
                else:
                    a, b = rng.randrange(Q), rng.randrange(Q)
                if op == OP_MH and kind not in (5,):
                    # keep z within the signed 23-bit range like the real flow
                    a = signed23(rng.randrange(2001) - 1000) & ((1 << 23) - 1)
                pairs.append((a, b))
            outs, first_ov = await run_stream(dut, op, gsel, pairs)
            for i, (a, b) in enumerate(pairs):
                exp = expect_pair(op, a, b, gamma2)
                assert outs[i] == exp, \
                    "op %d gsel %d pair %d: a=%d b=%d got %s expected %s" % (
                        op, gsel, i, a, b, outs[i], exp)
            latencies[(op, gsel)] = first_ov
    # fixed uniform latency across ops
    assert len(set(latencies.values())) == 1, \
        "non-uniform latency: %s" % latencies


@cocotb.test()
async def test_decompose_special_and_edges(dut):
    """Explicit FIPS-204 edge values, including the a-r0 == q-1 special
    case (a = q-1 -> r1 = 0, r0 = -1 for both alpha values) and the
    USEHINT wrap boundaries."""
    await reset(dut)
    for gsel, gamma2 in ((0, 95232), (1, 261888)):
        # special case: q-1 = m * alpha exactly -> r1 = 0, r0 = -1
        outs, _ = await run_stream(dut, OP_DEC, gsel, [(Q - 1, 0)])
        assert ref.decompose(Q - 1, gamma2) == (0, -1), "model sanity"
        assert outs[0][:2] == (0, -1), "special case: got %s" % (outs[0][:2],)
        # power2round boundaries around 2^12
        pairs = [(4096, 0), (4097, 0), (8191, 0), (8192, 0), (0, 0), (Q - 1, 0)]
        outs, _ = await run_stream(dut, OP_P2R, 0, pairs)
        for i, (a, _) in enumerate(pairs):
            r1, r0 = ref.power2_round(a)
            assert outs[i][:2] == (r1, r0), \
                "p2r a=%d: %s != %s" % (a, outs[i][:2], (r1, r0))
        # usehint wrap boundaries
        alpha = 2 * gamma2
        m = (Q - 1) // alpha
        # r1 == m-1 with r0 > 0: (r1+1) mod m wraps to 0
        r = (m - 1) * alpha + alpha // 2
        r1, r0 = ref.decompose(r, gamma2)
        assert r1 == m - 1 and r0 > 0, "wrap+ setup failed"
        assert ref.use_hint(1, r, gamma2) == 0, "wrap+ model sanity"
        outs, _ = await run_stream(dut, OP_UH, gsel, [(1, r)])
        assert outs[0][0] == 0, "usehint wrap+: got %d" % outs[0][0]
        # r1 == 0 with r0 <= 0: (r1-1) mod m wraps to m-1 (r = 0 -> r0 = 0)
        assert ref.use_hint(1, 0, gamma2) == m - 1, "wrap- model sanity"
        outs, _ = await run_stream(dut, OP_UH, gsel, [(1, 0)])
        assert outs[0][0] == m - 1, "usehint wrap-: got %d" % outs[0][0]
        # h = 0 passes r1 through unchanged
        outs, _ = await run_stream(dut, OP_UH, gsel, [(0, r)])
        assert outs[0][0] == r1, "usehint h=0: got %d expected %d" % (
            outs[0][0], r1)