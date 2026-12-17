"""cocotb testbench for rtl/core/packunpack.v — bit packing/unpacking.

Checks:
  1. Every vector in vectors/packunpack.json (simple_bit_pack,
     simple_bit_unpack, bit_pack, bit_unpack, hint_bit_pack,
     hint_bit_unpack). Expectations from the vectors; randomized
     expectations are computed with model/mldsa_ref.py. Any vector with
     expect:null would be checked as malformed (err must pulse, output
     ignored); none currently exist — the golden model accepts every
     vector's hint_bit_unpack encoding.
  2. Randomized: >= 20 cases per op (incl. W1_ENCODE b = m1 for both
     parameter sets, computed from q and gamma2 — not hardcoded), plus
     hand-built malformed hint encodings.

op encoding follows the docs/block_contracts.md section 6 table:
  0 SIMPLE_BIT_PACK, 1 SIMPLE_BIT_UNPACK, 2 BIT_PACK, 3 BIT_UNPACK,
  4 HINT_BIT_PACK, 5 HINT_BIT_UNPACK.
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

OP_SPACK, OP_SUNP, OP_BPACK, OP_BUNP, OP_HPACK, OP_FUNP = range(6)

async def reset(dut):
    # Restart the clock every test: cocotb kills background tasks at test
    # boundaries, so a start_soon'd clock from a previous test is dead.
    Clock(dut.clk, 10, unit="ns").start()
    dut.rst_n.value = 0
    dut.start.value = 0
    dut.coeff_valid.value = 0
    dut.byte_valid.value = 0
    dut.in_last.value = 0
    dut.op.value = 0
    dut.coeff_in.value = 0
    dut.byte_in.value = 0
    dut.p_a.value = 0
    dut.p_b.value = 0
    for _ in range(4):
        await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk)


def signed23(v):
    v &= (1 << 23) - 1
    return v - (1 << 23) if v >> 22 else v


async def run_stream(dut, op, pa, pb, coeffs=None, byts=None):
    """Drive one group; return dict with bytes/coeffs/out_last/err/done."""
    # inputs: coeffs (ops 0,2,4) or bytes (ops 1,3,5)
    if coeffs is not None:
        items = [(True, c) for c in coeffs]
    else:
        items = [(False, x) for x in byts]
    n = len(items)

    dut.op.value = op
    dut.p_a.value = pa
    dut.p_b.value = pb
    dut.start.value = 1
    dut.coeff_valid.value = 0
    dut.byte_valid.value = 0
    dut.in_last.value = 0
    await RisingEdge(dut.clk)
    dut.start.value = 0

    # input phase (one item per cycle, in_last with the last item)
    for k in range(n):
        is_c, val = items[k]
        dut.coeff_valid.value = 1 if is_c else 0
        dut.byte_valid.value = 0 if is_c else 1
        if is_c:
            dut.coeff_in.value = val
        else:
            dut.byte_in.value = val
        dut.in_last.value = 1 if k == n - 1 else 0
        await RisingEdge(dut.clk)
    dut.coeff_valid.value = 0
    dut.byte_valid.value = 0
    dut.in_last.value = 0

    # output phase: collect until done (edge -> ReadOnly sample -> writable)
    out_bytes = []
    out_coeffs = []
    out_last_seen = []
    err_seen = 0
    done_count = 0
    for _ in range(6000):
        await RisingEdge(dut.clk)
        await ReadOnly()       # settled post-edge values (Icarus NBA)
        if dut.out_byte_valid.value == 1:
            out_bytes.append(int(dut.byte_out.value))
        if dut.out_coeff_valid.value == 1:
            out_coeffs.append(signed23(int(dut.coeff_out.value))
                                if op == OP_BUNP else int(dut.coeff_out.value))
        if dut.out_last.value == 1:
            out_last_seen.append((len(out_bytes), len(out_coeffs)))
        if dut.err.value == 1:
            err_seen += 1
        if dut.done.value == 1:
            done_count += 1
        # Always advance out of the ReadOnly region before breaking, so the
        # caller can drive signals on the next run_stream without tripping
        # cocotb's "set value during ReadOnly" guard.
        await NextTimeStep()
        if done_count == 1:
            break
    assert done_count == 1, "done pulsed %d times" % done_count
    return {
        "bytes": out_bytes,
        "coeffs": out_coeffs,
        "out_last": out_last_seen,
        "err": err_seen,
    }


def unhex(s):
    return bytes(int(s[i:i + 2], 16) for i in range(0, len(s), 2))


def check_group(res, op, expect, malformed=False):
    if malformed:
        assert res["err"] >= 1, "err did not pulse on malformed input"
        return
    assert res["err"] == 0, "err pulsed on valid input"
    if op in (OP_SPACK, OP_BPACK, OP_HPACK):
        assert res["bytes"] == list(expect), \
            "byte mismatch: got %d bytes, expected %d" % (
                len(res["bytes"]), len(expect))
        for i, (g, e) in enumerate(zip(res["bytes"], expect)):
            assert g == e, "byte %d: got %d expected %d" % (i, g, e)
    elif op in (OP_SUNP, OP_BUNP):
        assert res["coeffs"] == list(expect), "coeff mismatch"
    # OP_FUNP: coefficient bits are compared by the caller (flattened).


@cocotb.test()
async def test_vectors(dut):
    await reset(dut)
    with open(os.path.join(VEC_DIR, "packunpack.json")) as f:
        vecs = json.load(f)
    for v in vecs:
        opname = v["op"]
        if opname == "simple_bit_pack":
            res = await run_stream(dut, OP_SPACK, 0, v["b"], coeffs=v["w"])
            check_group(res, OP_SPACK, unhex(v["expect"]))
        elif opname == "simple_bit_unpack":
            res = await run_stream(dut, OP_SUNP, 0, v["b"], byts=unhex(v["v"]))
            check_group(res, OP_SUNP, v["expect"])
        elif opname == "bit_pack":
            coeffs = [w % (1 << 23) for w in v["w"]]
            res = await run_stream(dut, OP_BPACK, v["a"], v["b"], coeffs=coeffs)
            check_group(res, OP_BPACK, unhex(v["expect"]))
        elif opname == "bit_unpack":
            res = await run_stream(dut, OP_BUNP, v["a"], v["b"], byts=unhex(v["v"]))
            check_group(res, OP_BUNP, v["expect"])
        elif opname == "hint_bit_pack":
            k = len(v["h"])
            coeffs = [bit for poly in v["h"] for bit in poly]
            res = await run_stream(dut, OP_HPACK, v["omega"], k, coeffs=coeffs)
            check_group(res, OP_HPACK, unhex(v["expect"]))
        elif opname == "hint_bit_unpack":
            res = await run_stream(dut, OP_FUNP, v["omega"], v["k"],
                                   byts=unhex(v["v"]))
            malformed = v["expect"] is None
            check_group(res, OP_FUNP, v["expect"], malformed=malformed)
            if not malformed:
                flat = [bit for poly in v["expect"] for bit in poly]
                assert res["coeffs"] == flat, "hint bits mismatch"


@cocotb.test()
async def test_random_simple_pack_unpack(dut):
    await reset(dut)
    rng = random.Random(0x5EED)
    # b values: vector-like (1023, 43) plus W1_ENCODE m1 for both parameter
    # sets, computed from q and gamma2 (not hardcoded).
    m1_sets = [(Q - 1) // (2 * 95232) - 1, (Q - 1) // (2 * 261888) - 1]
    bs = [1023, 43] + m1_sets
    for b in bs:
        for _ in range(22):
            w = [rng.randrange(b + 1) for _ in range(256)]
            packed = ref.simple_bit_pack(w, b)
            res = await run_stream(dut, OP_SPACK, 0, b, coeffs=w)
            check_group(res, OP_SPACK, packed)
            res = await run_stream(dut, OP_SUNP, 0, b, byts=packed)
            check_group(res, OP_SUNP, ref.simple_bit_unpack(packed, b))


@cocotb.test()
async def test_random_bit_pack_unpack(dut):
    await reset(dut)
    rng = random.Random(0xFA11)
    # parameter shapes mirroring the vectors and the signature encoding:
    # (eta, eta), (4, 4)-ish small, t0-style (2^(d-1)-1, 2^(d-1)), z-style
    # (gamma1-1, gamma1), and the large vector shape.
    shapes = [(2, 2), (4, 4), (4095, 4096), (131071, 131072),
              (2 ** 19 - 1, 2 ** 19)]
    for a, b in shapes:
        for _ in range(22):
            w = [rng.randrange(-a, b + 1) for _ in range(256)]
            packed = ref.bit_pack(w, a, b)
            coeffs = [x % (1 << 23) for x in w]
            res = await run_stream(dut, OP_BPACK, a, b, coeffs=coeffs)
            check_group(res, OP_BPACK, packed)
            res = await run_stream(dut, OP_BUNP, a, b, byts=packed)
            check_group(res, OP_BUNP, ref.bit_unpack(packed, a, b))


@cocotb.test()
async def test_random_hint_pack_unpack(dut):
    await reset(dut)
    rng = random.Random(0xC0FFEE)
    for omega, k in ((80, 4), (55, 6), (75, 8)):
        for _ in range(22):
            # random sparse h with total weight <= omega
            h = [[0] * 256 for _ in range(k)]
            budget = omega
            while budget > 0:
                i = rng.randrange(k)
                j = rng.randrange(256)
                if h[i][j] == 0:
                    h[i][j] = 1
                    budget -= 1
            packed = ref.hint_bit_pack(h, omega)
            coeffs = [bit for poly in h for bit in poly]
            res = await run_stream(dut, OP_HPACK, omega, k, coeffs=coeffs)
            check_group(res, OP_HPACK, packed)
            res = await run_stream(dut, OP_FUNP, omega, k, byts=packed)
            assert res["err"] == 0, "err on valid hint"
            assert res["coeffs"] == coeffs, "hint roundtrip mismatch"


@cocotb.test()
async def test_malformed_hints(dut):
    """Hand-built malformed encodings must pulse err. (The former
    expect:null vector was valid per the golden model and now carries its
    real decode in vectors/packunpack.json; malformed coverage lives here.)"""
    await reset(dut)
    omega, k = 80, 4
    # deterministic valid base: poly 0 has positions {10, 20}, poly 1 {30},
    # poly 2 {}, poly 3 {40}  ->  counts [2, 3, 3, 4], final index 4
    h = [[0] * 256 for _ in range(k)]
    h[0][10] = h[0][20] = 1
    h[1][30] = 1
    h[3][40] = 1
    valid = bytearray(ref.hint_bit_pack(h, omega))
    assert ref.hint_bit_unpack(bytes(valid), omega, k) is not None

    cases = {}
    # 1. count byte > omega
    c = bytearray(valid)
    c[omega] = omega + 1
    cases["count>omega"] = bytes(c)
    # 2. trailing nonzero byte after the final index (slot 4..omega-1)
    #    (wycheproof tcId=17 "non-zero padding in hints" class)
    c = bytearray(valid)
    c[10] = 200
    cases["trailing-nonzero"] = bytes(c)
    for name, y in cases.items():
        assert ref.hint_bit_unpack(y, omega, k) is None, \
            "model does not reject %s — test vector wrong" % name
        res = await run_stream(dut, OP_FUNP, omega, k, byts=y)
        assert res["err"] >= 1, "err did not pulse for malformed case %s" % name

    # 3. Contract-only malformed: block_contracts.md op-5 rules "positions
    #    within a poly not strictly increasing" and "y[omega+i] < running
    #    index" are err cases, but the RELAXED golden (monotonicity check
    #    dropped 2026-12-17 for ACVP cross-compat) ACCEPTS both. The DUT
    #    follows the contract; the golden over-accepts — documented
    #    divergence, tighten golden only with ACVP evidence in hand.
    contract_only = {}
    c = bytearray(valid)
    c[1] = 5  # poly 0 positions [10, 5] — not strictly increasing
    contract_only["non-monotonic"] = bytes(c)
    c = bytearray(valid)
    c[omega + 1] = 0  # poly 1 count 0 < running index 2
    contract_only["count<idx"] = bytes(c)
    for name, y in contract_only.items():
        assert ref.hint_bit_unpack(y, omega, k) is not None, \
            "golden no longer over-accepts %s — update this section" % name
        res = await run_stream(dut, OP_FUNP, omega, k, byts=y)
        assert res["err"] >= 1, \
            "err did not pulse for contract-malformed case %s" % name

    # 5. Regression: counts [1,2,3,4] with an all-zero positions region
    #    (every poly reads position 0). The golden model ACCEPTS this
    #    (Alg 21 only checks cnt bounds, strictly-increasing positions,
    #    and trailing zeros — a repeated position 0 violates none), and
    #    the RTL agrees (its slot-index rule was removed for the same
    #    reason). This is the former vectors/packunpack.json expect:null
    #    case, now a valid vector there.
    c = bytearray(omega + k)
    for i in range(k):
        c[omega + i] = i + 1
    res = await run_stream(dut, OP_FUNP, omega, k, byts=bytes(c))
    assert res["err"] == 0, "err pulsed on a model-valid encoding"
    model_h = ref.hint_bit_unpack(bytes(c), omega, k)
    assert model_h is not None
    assert res["coeffs"] == [b for poly in model_h for b in poly], \
        "decode of counts-[1,2,3,4] pattern mismatch"


@cocotb.test()
async def test_w1_encode_vectors(dut):
    """W1_ENCODE == SIMPLE_BIT_PACK with b = m1; build from random w1
    polynomials via the model and round-trip through the RTL."""
    await reset(dut)
    rng = random.Random(0xDA7A)
    for gamma2 in (95232, 261888):
        m1 = (Q - 1) // (2 * gamma2) - 1
        for _ in range(20):
            # w1 coefficients are high bits: in [0, m1]
            w1 = [rng.randrange(m1 + 1) for _ in range(256)]
            packed = ref.simple_bit_pack(w1, m1)
            res = await run_stream(dut, OP_SPACK, 0, m1, coeffs=w1)
            check_group(res, OP_SPACK, packed)
            res = await run_stream(dut, OP_SUNP, 0, m1, byts=packed)
            check_group(res, OP_SUNP, ref.simple_bit_unpack(packed, m1))