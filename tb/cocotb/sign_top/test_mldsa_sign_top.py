"""cocotb tests for mldsa_sign_top against NIST ACVP sigGen vectors.

Drives the top-level Sign FSM (sk + rnd + ctx/msg or mu streams) and compares
the sigma output stream byte-exact against
vectors/acvp/ML-DSA-sigGen-FIPS204/expectedResults.json.

Vector semantics (verified against scripts/run_acvp.py + model/mldsa_ref.py):
  * external groups (context+message): the DUT hashes mu from
    tr || 0x00 || len(ctx) || ctx || M  -> TB drives ctx/msg streams, mu_en=0.
  * internal mu groups (mu field):      TB drives mu stream, mu_en=1.
  * internal message groups (message):  the message field is hashed STRAIGHT
    into mu (mu = SHAKE256(tr || message)); it is NOT an M' and must not be
    stripped. tr = sk[64:128]. The TB precomputes mu and injects it (mu_en=1).
  * rnd: explicit in tg13+; absent (deterministic rnd=0^32) in tg1-12, which
    requires test_mode=1 (lifecycle gate on deterministic signing).

Env knobs:
  LIMIT_TESTS   tests per group (default 1; 0 = all)
  GROUP_IDS     comma-separated tgIds to run (default: all in-scope).
                NOTE: named GROUP_IDS, not GROUPS — GROUPS is a bash special
                variable and does not propagate through `VAR=... make`.
  GOLDEN_LIMIT  golden cross-check tests per group (default 1; 0 disables)
  REVIFY_LIMIT  max DUT sigmas to re-verify (default: all captured)

Timing pattern (Icarus-safe, same as the other top TBs):
  drive -> await RisingEdge -> await ReadOnly (settled reads)
        -> await NextTimeStep (writable again).
"""

import json
import os
import sys
from hashlib import shake_256

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge, ReadOnly, NextTimeStep

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
ACVP_DIR = os.path.join(ROOT, "vectors", "acvp", "ML-DSA-sigGen-FIPS204")
MODEL_DIR = os.path.join(ROOT, "model")

PS_SEL = {44: 0, 65: 1, 87: 2}
SKLEN = {44: 2560, 65: 4032, 87: 4896}
SIGLEN = {44: 2420, 65: 3309, 87: 4627}
# -87 signing: ExpandA (k*l=56 rejntt polys) + several rejection iterations
# of ExpandMask/NTT/INTT. Generous watchdog; env-overridable for debugging.
CYCLE_LIMIT = int(os.environ.get("SIGN_CYC_LIMIT", "12000000"))
READY_LIMIT = int(os.environ.get("SIGN_READY_LIMIT", "2000000"))

STATE_NAMES = {
    0: "IDLE", 1: "SK", 2: "RND", 3: "UNP", 4: "NTT", 5: "A", 6: "MU_SEL",
    7: "MU", 8: "MU_INJ", 9: "RDD", 10: "EM", 11: "YN", 12: "MV", 13: "INTT",
    14: "HB", 15: "WE", 16: "CT", 17: "SIB", 18: "CN", 19: "CXYZ", 20: "Z",
    21: "R0", 22: "H", 23: "CHK", 24: "VFY", 25: "SIGB", 26: "OUT",
    27: "ZERO", 28: "FIN"}


def fsm_state(dut):
    """Current FSM state name (dbg_state requires OPENMLODSA_DEBUG)."""
    try:
        return STATE_NAMES.get(int(dut.dbg_state.value), "?")
    except AttributeError:
        return "?"

# In-scope sigGen groups (preHash tg2/4/6/14/16/18 skipped).
IN_SCOPE = {1, 3, 5, 7, 8, 9, 10, 11, 12, 13, 15, 17, 19, 20, 21, 22, 23, 24}

# DUT sigma capture for the re-verify test: (tgId, tcId) -> record dict
DUT_SIGS = {}

# Clock task handle: cocotb kills background tasks at test boundaries, so
# keep the handle and restart when a DUT-driven test needs it again.
_clk_task = None


def ensure_clock(dut):
    global _clk_task
    if _clk_task is None or _clk_task.done():
        _clk_task = cocotb.start_soon(Clock(dut.clk, 10, unit="ns").start())


def hx(s):
    return bytes.fromhex(s) if s else b""


async def step(dut):
    await RisingEdge(dut.clk)
    await ReadOnly()
    await NextTimeStep()


async def reset(dut):
    dut.rst_n.value = 0
    for sig in ("start", "sk_valid", "sk_last", "rnd_valid", "ctx_valid",
                "msg_valid", "msg_last", "mu_valid", "sig_ready",
                "test_mode", "mu_en", "fault_en"):
        getattr(dut, sig).value = 0
    for bus in ("ps_sel", "sk_byte", "rnd_byte", "ctx_byte", "msg_byte",
                "mu_byte", "ctx_len"):
        getattr(dut, bus).value = 0
    for _ in range(4):
        await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    await step(dut)


async def drive_stream(dut, ready, valid, data, payload, last=None):
    """Byte stream; each byte waits for the DUT's ready before driving.
    `last` (optional signal name) asserts with the final byte."""
    for i, b in enumerate(payload):
        waits = 0
        while int(getattr(dut, ready).value) != 1:
            await step(dut)
            waits += 1
            if waits > READY_LIMIT:
                raise AssertionError(
                    f"{ready} stuck for {READY_LIMIT} cycles (FSM="
                    f"{fsm_state(dut)}, byte {i}/{len(payload)})")
        getattr(dut, valid).value = 1
        getattr(dut, data).value = b
        if last is not None and i == len(payload) - 1:
            getattr(dut, last).value = 1
        await step(dut)
        getattr(dut, valid).value = 0
        if last is not None:
            getattr(dut, last).value = 0


async def run_sign(dut, ps, sk, rnd, ctx=b"", msg=b"", mu=None,
                   test_mode=1, fault=0, mu_en=None):
    """One full Sign operation. Returns (sig, cycles_delta, ok, zeroed).

    mu=None -> external path (ctx/msg streams driven); mu set -> injection
    path (mu stream driven, ctx/msg idle). mu_en overrides the derived
    injection enable (for the illegal-mu negative test).
    """
    assert len(sk) == SKLEN[ps], f"sk {len(sk)} != {SKLEN[ps]}"
    assert len(rnd) == 32
    cyc_base = int(dut.cycles.value)
    dut.sig_ready.value = 1
    dut.ps_sel.value = PS_SEL[ps]
    dut.ctx_len.value = len(ctx)
    dut.test_mode.value = test_mode
    dut.mu_en.value = (mu is not None) if mu_en is None else mu_en
    dut.fault_en.value = fault
    await step(dut)
    dut.start.value = 1
    await step(dut)
    dut.start.value = 0

    await drive_stream(dut, "sk_ready", "sk_valid", "sk_byte", sk,
                       last="sk_last")
    await drive_stream(dut, "rnd_ready", "rnd_valid", "rnd_byte", rnd)
    if mu is not None:
        await drive_stream(dut, "mu_ready", "mu_valid", "mu_byte", mu)
    else:
        await drive_stream(dut, "ctx_ready", "ctx_valid", "ctx_byte", ctx)
        await drive_stream(dut, "msg_ready", "msg_valid", "msg_byte", msg,
                           last="msg_last")

    # Collect sig while waiting for done: the sig stream (success path)
    # always precedes done; error paths produce no sig bytes at all.
    out = bytearray()
    cyc = 0
    last_state = "?"
    while True:
        await RisingEdge(dut.clk)
        await ReadOnly()
        done = int(dut.done.value) == 1
        if int(dut.sig_valid.value) == 1:
            try:
                out.append(int(dut.sig_byte.value))
            except ValueError:
                raise AssertionError(
                    f"X on sig_byte at byte {len(out)} (last="
                    f"{int(dut.sig_last.value)})")
            if int(dut.sig_last.value) == 1 and len(out) != SIGLEN[ps]:
                raise AssertionError(
                    f"sig stream ended early ({len(out)}/{SIGLEN[ps]} B)")
        await NextTimeStep()
        if done:
            cy = int(dut.cycles.value) - cyc_base
            return bytes(out), cy, int(dut.result_ok.value), \
                int(dut.sec_zeroed.value)
        cyc += 1
        if cyc % 200000 == 0:
            last_state = fsm_state(dut)
            dut._log.info(f"  ...{cyc} cycles (FSM={last_state}, "
                          f"sig {len(out)} B)")
        if cyc > CYCLE_LIMIT:
            raise AssertionError(
                f"done timeout ({len(out)} sig bytes collected, last FSM="
                f"{last_state})")


def group_kind(t):
    """Classify a sigGen test: 'ext' (ctx+msg), 'mu', or 'msg' (internal)."""
    if "mu" in t:
        return "mu"
    if "context" in t:
        return "ext"
    return "msg"


def test_inputs(t):
    """(ps-independent) inputs for one test: sk, rnd, ctx, msg, mu."""
    sk = hx(t["sk"])
    rnd = hx(t["rnd"]) if "rnd" in t else bytes(32)
    kind = group_kind(t)
    if kind == "ext":
        return sk, rnd, hx(t["context"]), hx(t["message"]), None
    if kind == "mu":
        return sk, rnd, b"", b"", hx(t["mu"])
    # internal message: mu = SHAKE256(tr || message); tr = sk[64:128]
    return sk, rnd, b"", b"", shake_256(sk[64:128] + hx(t["message"])).digest(64)


def load_acvp():
    with open(os.path.join(ACVP_DIR, "prompt.json")) as f:
        prompt = json.load(f)
    with open(os.path.join(ACVP_DIR, "expectedResults.json")) as f:
        expect = json.load(f)
    exp = {(tg["tgId"], t["tcId"]): hx(t["signature"])
           for tg in expect["testGroups"] for t in tg["tests"]}
    return prompt, exp


@cocotb.test()
async def acvp_siggen(dut):
    ensure_clock(dut)
    await reset(dut)
    prompt, exp = load_acvp()

    limit = int(os.environ.get("LIMIT_TESTS", "1"))
    only = os.environ.get("GROUP_IDS", "")
    only_ids = ({int(x) for x in only.split(",") if x.strip()}
                if only else set(IN_SCOPE))

    n_run = n_pass = 0
    total_cyc = 0
    per_tag = {}
    for tg in prompt["testGroups"]:
        tg_id = tg["tgId"]
        if tg_id not in IN_SCOPE or tg_id not in only_ids:
            continue
        ps = int(tg["parameterSet"].split("-")[-1])
        tag = f"tg{tg_id}-ML-DSA-{ps}"
        ran = 0
        for t in tg["tests"]:
            if limit and ran >= limit:
                break
            sk, rnd, ctx, msg, mu = test_inputs(t)
            sig, cyc, ok, zeroed = await run_sign(dut, ps, sk, rnd,
                                                  ctx, msg, mu)
            total_cyc += cyc
            per_tag[tag] = per_tag.get(tag, 0) + cyc
            ran += 1
            n_run += 1
            want = exp[(tg_id, t["tcId"])]
            DUT_SIGS[(tg_id, t["tcId"])] = {
                "ps": ps, "sig": sig, "kind": group_kind(t), "t": t,
                "sk": sk}
            if not ok or not zeroed:
                raise AssertionError(
                    f"{tag} tcId={t['tcId']}: result_ok={ok} "
                    f"sec_zeroed={zeroed}")
            if sig != want:
                first = next((i for i, (a, b) in enumerate(zip(sig, want))
                              if a != b), min(len(sig), len(want)))
                with open("/tmp/sign_dut.bin", "wb") as f:
                    f.write(sig)
                with open("/tmp/sign_want.bin", "wb") as f:
                    f.write(want)
                dut._log.error(
                    f"{tag} tcId={t['tcId']}: sigma mismatch (got "
                    f"{len(sig)} B, want {len(want)} B; first diff at {first}; "
                    f"dumped to /tmp/sign_dut.bin + /tmp/sign_want.bin)")
                raise AssertionError(f"{tag} tcId={t['tcId']}: not byte-exact")
            n_pass += 1
            dut._log.info(f"{tag} tcId={t['tcId']} OK ({cyc} cycles)")

    dut._log.info(f"ACVP sigGen RTL run: {n_pass}/{n_run} passed, "
                  f"{total_cyc} total cycles")
    for tag in sorted(per_tag):
        dut._log.info(f"  {tag}: {per_tag[tag]} cycles")
    assert n_run > 0, "no tests ran"


@cocotb.test()
async def golden_crosscheck(dut):
    """Golden oracle (sign_internal) vs ACVP expectedResults.

    Covers all three interface kinds per parameter set: external
    (format_message), injected mu, and internal message (hashed straight
    into mu). Independent of the DUT.
    """
    limit = int(os.environ.get("GOLDEN_LIMIT", "1"))
    if limit == 0:
        dut._log.info("golden crosscheck skipped (GOLDEN_LIMIT=0)")
        return
    prompt, exp = load_acvp()
    if MODEL_DIR not in sys.path:
        sys.path.insert(0, MODEL_DIR)
    from mldsa_ref import sign_internal, format_message

    picks = {44: (1, 7, 8), 65: (3, 9, 10), 87: (5, 11, 12)}
    n = 0
    for tg in prompt["testGroups"]:
        tg_id = tg["tgId"]
        ps = int(tg["parameterSet"].split("-")[-1])
        if tg_id not in picks[ps]:
            continue
        for t in tg["tests"][:limit]:
            sk, rnd, ctx, msg, mu = test_inputs(t)
            kind = group_kind(t)
            if kind == "ext":
                got = sign_internal(sk, format_message(msg, ctx), rnd, ps)
            elif kind == "mu":
                got = sign_internal(sk, b"", rnd, ps, mu=mu)
            else:
                got = sign_internal(sk, hx(t["message"]), rnd, ps)
            want = exp[(tg_id, t["tcId"])]
            assert got == want, \
                f"tg{tg_id} tcId={t['tcId']}: golden sig != ACVP sig"
            n += 1
    dut._log.info(f"golden crosscheck: {n}/{n} agree with ACVP vectors")


def pk_from_sk(sk, ps):
    """Rebuild pk from sk: t = A.s1 + s2 (all inputs are in sk), then
    Power2Round. Self-checks against the stored t0 before returning."""
    if MODEL_DIR not in sys.path:
        sys.path.insert(0, MODEL_DIR)
    from mldsa_ref import (sk_decode, expand_a, ntt, matrix_vector_ntt,
                           intt_rows, poly_add, power2_round, pk_encode)
    rho, K, tr, s1, s2, t0 = sk_decode(sk, ps)
    a_hat = expand_a(rho, ps)
    t_hat = matrix_vector_ntt(a_hat, [ntt(s) for s in s1])
    t = [poly_add(x, y) for x, y in zip(intt_rows(t_hat), s2)]
    t1 = [[power2_round(c, 13)[0] for c in poly] for poly in t]
    t0_check = [[power2_round(c, 13)[1] for c in poly] for poly in t]
    assert t0_check == t0, "pk reconstruction self-check failed (t0)"
    return pk_encode(rho, t1, ps)


@cocotb.test()
async def golden_reverify(dut):
    """Re-verify DUT sigmas with an independently reconstructed pk.

    pk = rho || t1 where t = A.s1 + s2 is recomputed from sk itself (the
    stored t0 bytes must match, proving the reconstruction). Each captured
    DUT sigma is then checked with the golden verify_internal under the
    matching mu/mp for its group kind.
    """
    limit = int(os.environ.get("REVIFY_LIMIT", "0"))
    if MODEL_DIR not in sys.path:
        sys.path.insert(0, MODEL_DIR)
    from mldsa_ref import verify_internal, format_message

    if not DUT_SIGS:
        dut._log.warning("no DUT sigmas captured (acvp_siggen skipped?) — "
                         "re-verify has nothing to check")
        return
    items = sorted(DUT_SIGS.items())
    if limit:
        items = items[:limit]
    n = 0
    for (tg_id, tc_id), rec in items:
        ps = rec["ps"]
        pk = pk_from_sk(rec["sk"], ps)
        t = rec["t"]
        if rec["kind"] == "ext":
            mp = format_message(hx(t["message"]), hx(t["context"]))
            ok = verify_internal(pk, mp, rec["sig"], ps)
        elif rec["kind"] == "mu":
            ok = verify_internal(pk, b"", rec["sig"], ps, mu=hx(t["mu"]))
        else:
            ok = verify_internal(pk, hx(t["message"]), rec["sig"], ps)
        assert ok, f"tg{tg_id} tcId={tc_id}: DUT sigma failed re-verify"
        n += 1
    dut._log.info(f"golden re-verify: {n}/{n} DUT sigmas verify")


@cocotb.test()
async def negative_tests(dut):
    """Lifecycle + fault defenses (test_mode-gated), all on ML-DSA-44.

    1. fault_en (test_mode=1): verify-after-sign forced to fail ->
       result_ok=0, sec_zeroed=1, no sigma bytes.
    2. deterministic rnd=0^32 without test_mode: det_err -> result_ok=0.
    3. mu_en without test_mode: illegal_mu -> result_ok=0 (hash path runs).
    4. fault_en without test_mode: fault ignored -> normal success (uses
       tg13, which carries a nonzero rnd so det_err does not confound).
    """
    ensure_clock(dut)
    await reset(dut)
    prompt, exp = load_acvp()
    tg1 = next(g for g in prompt["testGroups"] if g["tgId"] == 1)
    t = tg1["tests"][0]
    ps = 44
    sk = hx(t["sk"])
    ctx = hx(t["context"])
    msg = hx(t["message"])

    # 1. fault injection
    sig, _, ok, zeroed = await run_sign(dut, ps, sk, bytes(32), ctx, msg,
                                        test_mode=1, fault=1)
    assert not ok and zeroed and sig == b"", \
        f"fault test: ok={ok} zeroed={zeroed} sig={len(sig)} B"
    dut._log.info("negative: fault_en -> result_ok=0, zeroized, no sigma")

    # 2. deterministic rnd without test_mode
    sig, _, ok, zeroed = await run_sign(dut, ps, sk, bytes(32), ctx, msg,
                                        test_mode=0)
    assert not ok and zeroed and sig == b"", \
        f"det-rnd test: ok={ok} zeroed={zeroed} sig={len(sig)} B"
    dut._log.info("negative: rnd=0 without test_mode -> result_ok=0")

    # 3. mu_en without test_mode: illegal_mu, hash path still runs
    sig, _, ok, zeroed = await run_sign(dut, ps, sk, bytes(32), ctx, msg,
                                        test_mode=0, mu_en=1)
    assert not ok and zeroed and sig == b"", \
        f"mu_en test: ok={ok} zeroed={zeroed} sig={len(sig)} B"
    dut._log.info("negative: mu_en w/o test_mode -> result_ok=0")

    # 4. fault_en without test_mode is ignored -> success. Needs a nonzero
    # rnd to avoid det_err: tg13 (hedged) test 0.
    tg13 = next(g for g in prompt["testGroups"] if g["tgId"] == 13)
    t13 = tg13["tests"][0]
    sk13, rnd13, ctx13, msg13, _ = test_inputs(t13)
    sig, _, ok, zeroed = await run_sign(dut, 44, sk13, rnd13, ctx13, msg13,
                                        test_mode=0, fault=1)
    want13 = exp[(13, t13["tcId"])]
    assert ok and zeroed and sig == want13, \
        f"fault-gate test: ok={ok} zeroed={zeroed} match={sig == want13}"
    dut._log.info("negative: fault_en w/o test_mode ignored -> success")