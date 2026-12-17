"""cocotb tests for mldsa_verify_top against NIST ACVP sigVer vectors.

Drives the top-level Verify FSM with real pk/signature/message streams from
vectors/acvp/ML-DSA-sigVer-FIPS204 and compares result_valid against the
ACVP expected testPassed.

Group coverage (preHash/HashML-DSA groups are skipped, out of v1 scope):
  - external interface: ctx + msg streams (DUT builds M' internally)
  - internal interface with 'mu':  mu injection via mu stream
                                  (test_mode=1, mu_en=1)
  - internal interface with 'message': 'message' holds representative bytes
    hashed straight into mu (mu = SHAKE256(tr||message), tr = SHAKE256(pk);
    golden verify_internal, 45/45). Not a well-formed M' (no 0x00 header),
    so the TB hashes mu and injects it via the mu path.

Env knobs:
  LIMIT_TESTS  tests per group (default 1; 0 = all)
  GROUPS       comma-separated tgIds to run (default: all in-scope groups)

Timing pattern (Icarus-safe, same as the block TBs):
  drive -> await RisingEdge -> await ReadOnly (settled reads)
        -> await NextTimeStep (writable again).
The `cycles` counter is never reset by rst_n, so the TB snapshots it before
start and reports the delta.
"""

import hashlib
import json
import os

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge, ReadOnly, NextTimeStep

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
ACVP_DIR = os.path.join(ROOT, "vectors", "acvp", "ML-DSA-sigVer-FIPS204")

PS_SEL = {44: 0, 65: 1, 87: 2}
CYCLE_LIMIT = 8_000_000  # watchdog per operation (-87 expects ~600k)


def hx(s):
    return bytes.fromhex(s) if s else b""


async def step(dut):
    await RisingEdge(dut.clk)
    await ReadOnly()
    await NextTimeStep()


async def reset(dut):
    dut.rst_n.value = 0
    for sig in ("start", "test_mode", "mu_en", "pk_valid", "ctx_valid",
                "msg_valid", "sig_valid", "mu_valid", "pk_last", "msg_last",
                "sig_last"):
        getattr(dut, sig).value = 0
    for bus in ("ps_sel", "ctx_len", "pk_byte", "ctx_byte", "msg_byte",
                "sig_byte", "mu_byte"):
        getattr(dut, bus).value = 0
    for _ in range(4):
        await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    await step(dut)


async def drive_bytes(dut, valid, data, ready, last, payload, name):
    """Ready/valid byte stream. `last` (or None) is asserted with the final
    byte. Watchdog on ready starvation."""
    cyc = 0
    n = len(payload)
    for i, b in enumerate(payload):
        while int(ready.value) != 1:
            await RisingEdge(dut.clk)
            await ReadOnly()
            await NextTimeStep()
            cyc += 1
            if cyc > CYCLE_LIMIT:
                raise AssertionError(f"{name}: ready never asserted "
                                     f"(stuck at byte {i}/{n})")
        valid.value = 1
        data.value = b
        if last is not None and i == n - 1:
            last.value = 1
        await RisingEdge(dut.clk)   # DUT samples valid here
        await ReadOnly()
        await NextTimeStep()
        valid.value = 0
        if last is not None:
            last.value = 0


async def wait_done(dut, cyc_base):
    """Wait for the done pulse; return (result_valid, cycles_delta)."""
    cyc = 0
    while True:
        await RisingEdge(dut.clk)
        await ReadOnly()
        if int(dut.done.value) == 1:
            rv = int(dut.result_valid.value)
            cy = int(dut.cycles.value) - cyc_base
            await NextTimeStep()
            return rv, cy
        await NextTimeStep()
        cyc += 1
        if cyc > CYCLE_LIMIT:
            raise AssertionError("done timeout (FSM stuck?)")


async def run_verify(dut, ps, pk, sig, ctx, msg, mu, test_mode, mu_en):
    """One full Verify operation. mu=None -> hash path; else inject."""
    cyc_base = int(dut.cycles.value)
    dut.ps_sel.value = PS_SEL[ps]
    dut.test_mode.value = test_mode
    dut.mu_en.value = mu_en
    dut.ctx_len.value = len(ctx)
    await step(dut)
    dut.start.value = 1
    await step(dut)
    dut.start.value = 0

    await drive_bytes(dut, dut.pk_valid, dut.pk_byte, dut.pk_ready,
                      dut.pk_last, pk, "pk")
    if mu is not None:
        # mu injection (test_mode=1): the DUT goes S_MU_SEL -> S_MU_INJ and
        # never enters S_MU, so msg_ready/ctx_ready are never asserted.
        # Driving the msg stream here would wait forever (that hung the
        # first full sweep for 43 min until vvp died). No ctx/msg handshake.
        assert len(mu) == 64
        await drive_bytes(dut, dut.mu_valid, dut.mu_byte, dut.mu_ready,
                          None, mu, "mu")
    else:
        if ctx:
            await drive_bytes(dut, dut.ctx_valid, dut.ctx_byte,
                              dut.ctx_ready, None, ctx, "ctx")
        if msg:
            await drive_bytes(dut, dut.msg_valid, dut.msg_byte,
                              dut.msg_ready, dut.msg_last, msg, "msg")
        else:
            # Zero-length message: per the Keccak absorb contract (keccak.v
            # header), a single cycle with msg_last=1 and msg_valid=0 (no
            # byte). Driving msg_valid=1 here would make the DUT absorb a
            # stale byte into M' and corrupt mu.
            cyc = 0
            while int(dut.msg_ready.value) != 1:
                await step(dut)
                cyc += 1
                if cyc > CYCLE_LIMIT:
                    raise AssertionError("msg_ready never asserted "
                                         "(zero-length msg terminator)")
            dut.msg_valid.value = 0
            dut.msg_last.value = 1
            await step(dut)
            dut.msg_last.value = 0
    await drive_bytes(dut, dut.sig_valid, dut.sig_byte, dut.sig_ready,
                      dut.sig_last, sig, "sig")
    return await wait_done(dut, cyc_base)


def load_acvp():
    prompt = json.load(open(os.path.join(ACVP_DIR, "prompt.json")))
    expect = json.load(open(os.path.join(ACVP_DIR, "expectedResults.json")))
    exp = {}
    for tg in expect["testGroups"]:
        for t in tg["tests"]:
            exp[(tg["tgId"], t["tcId"])] = bool(t["testPassed"])
    return prompt, exp


@cocotb.test()
async def acvp_sigver(dut):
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
        if tg.get("preHash") == "preHash":
            continue  # HashML-DSA out of v1 scope
        ps = int(tg["parameterSet"].split("-")[-1])
        iface = tg.get("signatureInterface", "external")
        tag = f"tg{tg_id}-ML-DSA-{ps}-{iface}"
        for t in tg["tests"]:
            n_run_here = stats.get(tag, 0)
            if limit and n_run_here >= limit:
                continue
            pk = hx(t["pk"])
            sig = hx(t["signature"])
            if iface == "internal" and "mu" in t:
                ctx, msg, mu = b"", b"", hx(t["mu"])
                test_mode, mu_en = 1, 1
            elif iface == "internal":
                # NIST 'message' = representative bytes hashed straight
                # into mu: mu = SHAKE256(tr || message), tr = SHAKE256(pk)
                # (golden verify_internal; 45/45 on tg8/10/12). The first
                # byte is NOT the M' 0x00 header, so the DUT cannot
                # rebuild it from ctx/msg streams — hash mu in the TB and
                # inject it through the mu path.
                tr = hashlib.shake_256(pk).digest(64)
                mu = hashlib.shake_256(tr + hx(t["message"])).digest(64)
                ctx, msg = b"", b""
                test_mode, mu_en = 1, 1
            else:
                ctx, msg = hx(t.get("context", "")), hx(t["message"])
                mu = None
                test_mode, mu_en = 0, 0

            rv, cyc = await run_verify(dut, ps, pk, sig, ctx, msg, mu,
                                       test_mode, mu_en)
            want = exp[(tg_id, t["tcId"])]
            stats[tag] = n_run_here + 1
            n_run += 1
            if bool(rv) == want:
                n_pass += 1
            else:
                dut._log.error(
                    f"{tag} tcId={t['tcId']}: result_valid={rv} "
                    f"expected={want}")
                raise AssertionError(
                    f"{tag} tcId={t['tcId']}: got {rv}, want {want}")
            dut._log.info(f"{tag} tcId={t['tcId']} OK ({cyc} cycles, "
                          f"valid={rv})")

    dut._log.info(f"ACVP sigVer RTL run: {n_pass}/{n_run} passed")
    assert n_run > 0, "no tests ran"