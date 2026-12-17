"""cocotb tests for mldsa_keygen_top against NIST ACVP keyGen vectors.

Drives the top-level KeyGen FSM with a 32-byte seed stream and compares the
pk/sk output streams byte-exact against
vectors/acvp/ML-DSA-keyGen-FIPS204/expectedResults.json (all 75 vectors:
3 parameter sets x 25 tests).

A second test cross-checks the golden oracle (model/mldsa_ref.py
keygen_internal) against the same expected results, so a failure can be
attributed to either the RTL or the vector/oracle pair.

Env knobs:
  LIMIT_TESTS   tests per group (default 1; 0 = all)
  GROUPS        comma-separated tgIds to run (default: all)
  GOLDEN_LIMIT  golden cross-check tests per group (default 1; 0 disables)

Timing pattern (Icarus-safe, same as the other top TBs):
  drive -> await RisingEdge -> await ReadOnly (settled reads)
        -> await NextTimeStep (writable again).
The `cycles` counter resets with rst_n here, so the TB snapshots it before
start and reports the delta anyway (robust to either policy).
"""

import json
import os
import sys

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge, ReadOnly, NextTimeStep

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
ACVP_DIR = os.path.join(ROOT, "vectors", "acvp", "ML-DSA-keyGen-FIPS204")
MODEL_DIR = os.path.join(ROOT, "model")

PS_SEL = {44: 0, 65: 1, 87: 2}
# -87 expects ~200k cycles (ExpandA dominates); generous watchdog.
CYCLE_LIMIT = 4_000_000


def hx(s):
    return bytes.fromhex(s) if s else b""


async def step(dut):
    await RisingEdge(dut.clk)
    await ReadOnly()
    await NextTimeStep()


async def reset(dut):
    dut.rst_n.value = 0
    for sig in ("start", "seed_valid", "seed_last", "pk_ready", "sk_ready"):
        getattr(dut, sig).value = 0
    for bus in ("ps_sel", "seed_byte"):
        getattr(dut, bus).value = 0
    for _ in range(4):
        await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    await step(dut)


async def drive_seed(dut, seed):
    """32-byte seed stream; seed_last with the final byte."""
    assert len(seed) == 32
    while int(dut.seed_ready.value) != 1:
        await step(dut)
    for i, b in enumerate(seed):
        dut.seed_valid.value = 1
        dut.seed_byte.value = b
        if i == 31:
            dut.seed_last.value = 1
        await step(dut)
        dut.seed_valid.value = 0
        dut.seed_last.value = 0


async def collect_stream(dut, valid, data, last, nbytes, name):
    """Ready is held high by the caller, so every valid cycle is accepted.
    Returns the collected bytes; `last` marks the final byte."""
    out = bytearray()
    cyc = 0
    while True:
        await RisingEdge(dut.clk)
        await ReadOnly()
        v = int(valid.value) == 1
        await NextTimeStep()
        if v:
            # data/last only meaningful while valid (else X pre-arming)
            try:
                out.append(int(data.value))
            except ValueError:
                raise AssertionError(
                    f"{name}: X on data bus at byte {len(out)}/{nbytes} "
                    f"(valid={v}, last={last.value})")
            if int(last.value) == 1:
                if len(out) != nbytes:
                    raise AssertionError(
                        f"{name}: stream ended early ({len(out)}/{nbytes} B)")
                return bytes(out), cyc
        cyc += 1
        if cyc > CYCLE_LIMIT:
            raise AssertionError(f"{name}: stream timeout "
                                 f"({len(out)}/{nbytes} B)")


async def wait_done(dut, cyc_base):
    """Wait for the done pulse; return cycles delta."""
    cyc = 0
    while True:
        await RisingEdge(dut.clk)
        await ReadOnly()
        if int(dut.done.value) == 1:
            cy = int(dut.cycles.value) - cyc_base
            await NextTimeStep()
            return cy
        await NextTimeStep()
        cyc += 1
        if cyc > CYCLE_LIMIT:
            raise AssertionError("done timeout (FSM stuck?)")


async def run_keygen(dut, ps, seed):
    """One full KeyGen operation. Returns (pk, sk, cycles_delta)."""
    cyc_base = int(dut.cycles.value)
    # Ready held high: outputs hold-until-ack but we always ack.
    dut.pk_ready.value = 1
    dut.sk_ready.value = 1
    dut.ps_sel.value = PS_SEL[ps]
    await step(dut)
    dut.start.value = 1
    await step(dut)
    dut.start.value = 0

    await drive_seed(dut, seed)
    # Stream lengths are parameter-set dependent.
    pklen = {44: 1312, 65: 1952, 87: 2592}[ps]
    sklen = {44: 2560, 65: 4032, 87: 4896}[ps]
    pk, _ = await collect_stream(dut, dut.pk_valid, dut.pk_byte,
                                 dut.pk_last, pklen, "pk")
    sk, _ = await collect_stream(dut, dut.sk_valid, dut.sk_byte,
                                 dut.sk_last, sklen, "sk")
    cyc = await wait_done(dut, cyc_base)
    return pk, sk, cyc


def load_acvp():
    prompt = json.load(open(os.path.join(ACVP_DIR, "prompt.json")))
    expect = json.load(open(os.path.join(ACVP_DIR, "expectedResults.json")))
    exp = {}
    for tg in expect["testGroups"]:
        for t in tg["tests"]:
            exp[(tg["tgId"], t["tcId"])] = (hx(t["pk"]), hx(t["sk"]))
    return prompt, exp


@cocotb.test()
async def acvp_keygen(dut):
    Clock(dut.clk, 10, unit="ns").start()
    await reset(dut)
    prompt, exp = load_acvp()

    limit = int(os.environ.get("LIMIT_TESTS", "1"))
    only = os.environ.get("GROUPS", "")
    only_ids = {int(x) for x in only.split(",") if x.strip()} if only else None

    n_run = n_pass = 0
    stats = {}
    for tg in prompt["testGroups"]:
        tg_id = tg["tgId"]
        if only_ids is not None and tg_id not in only_ids:
            continue
        ps = int(tg["parameterSet"].split("-")[-1])
        tag = f"tg{tg_id}-ML-DSA-{ps}"
        for t in tg["tests"]:
            n_run_here = stats.get(tag, 0)
            if limit and n_run_here >= limit:
                continue
            seed = hx(t["seed"])
            pk, sk, cyc = await run_keygen(dut, ps, seed)
            want_pk, want_sk = exp[(tg_id, t["tcId"])]
            stats[tag] = n_run_here + 1
            n_run += 1
            if pk == want_pk and sk == want_sk:
                n_pass += 1
            else:
                if pk != want_pk:
                    dut._log.error(
                        f"{tag} tcId={t['tcId']}: pk mismatch "
                        f"(got {len(pk)} B, want {len(want_pk)} B; "
                        f"first diff at "
                        f"{next((i for i, (a, b) in enumerate(zip(pk, want_pk)) if a != b), -1)})")
                if sk != want_sk:
                    dut._log.error(
                        f"{tag} tcId={t['tcId']}: sk mismatch "
                        f"(got {len(sk)} B, want {len(want_sk)} B; "
                        f"first diff at "
                        f"{next((i for i, (a, b) in enumerate(zip(sk, want_sk)) if a != b), -1)})")
                raise AssertionError(
                    f"{tag} tcId={t['tcId']}: pk/sk not byte-exact")
            dut._log.info(f"{tag} tcId={t['tcId']} OK "
                          f"(pk {len(pk)} B, sk {len(sk)} B, {cyc} cycles)")

    dut._log.info(f"ACVP keyGen RTL run: {n_pass}/{n_run} passed")
    assert n_run > 0, "no tests ran"


@cocotb.test()
async def golden_crosscheck(dut):
    """Golden oracle (keygen_internal) vs ACVP expectedResults.

    Independent of the DUT: validates that the vectors and the oracle agree
    before blaming either for an RTL mismatch. Pure Python, runs after
    reset without driving the DUT.
    """
    limit = int(os.environ.get("GOLDEN_LIMIT", "1"))
    if limit == 0:
        dut._log.info("golden crosscheck skipped (GOLDEN_LIMIT=0)")
        return
    prompt, exp = load_acvp()
    if MODEL_DIR not in sys.path:
        sys.path.insert(0, MODEL_DIR)
    from mldsa_ref import keygen_internal

    n = 0
    for tg in prompt["testGroups"]:
        tg_id = tg["tgId"]
        ps = int(tg["parameterSet"].split("-")[-1])
        for t in tg["tests"][:limit]:
            seed = hx(t["seed"])
            pk_g, sk_g = keygen_internal(seed, ps)
            want_pk, want_sk = exp[(tg_id, t["tcId"])]
            assert pk_g == want_pk, \
                f"tg{tg_id} tcId={t['tcId']}: golden pk != ACVP pk"
            assert sk_g == want_sk, \
                f"tg{tg_id} tcId={t['tcId']}: golden sk != ACVP sk"
            n += 1
    dut._log.info(f"golden crosscheck: {n}/{n} agree with ACVP vectors")