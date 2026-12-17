"""Stage-by-stage RTL-vs-golden comparison for one ACVP ML-DSA-44 verify.

Runs tgId=1 tcId=1 (external interface, expected PASS) through
mldsa_verify_top, then compares every dumped pipeline memory (see the
OPENMLODSA_DEBUG $writememh block in mldsa_verify_top.v) against the
golden-model intermediate of the same stage, in datapath order. The first
stage that diverges localises the c_match=0 bug.

Run with the debug define:
  rm -rf sim_build
  make SIM=icarus MODULE=test_w1cmp COMPILE_ARGS=-DOPENMLODSA_DEBUG
"""

import glob
import os
import sys

import cocotb
from cocotb.triggers import RisingEdge, ReadOnly, NextTimeStep

import test_mldsa_verify_top as T

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "model"))
import mldsa_ref as M  # noqa: E402

DUMP_DIR = "/tmp"
DUMP_PREFIX = "oml_dbg_"


def hx(s):
    return bytes.fromhex(s) if s else b""


def read_dump(name):
    path = os.path.join(DUMP_DIR, DUMP_PREFIX + name + ".hex")
    vals = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("//") or "x" in line.lower():
                continue  # Icarus header comment / unwritten (X) entries
            vals.append(int(line, 16))
    return vals


def sign23(v):
    """RTL 23-bit two's-complement -> signed python int."""
    return v - (1 << 23) if v & (1 << 22) else v


def cmp_stage(dut, name, rtl, golden, signed_rtl=False):
    """Compare rtl list vs golden list. Returns None if equal, else
    (n_bad, [(idx, rtl_val, golden_val), ...up to 5])."""
    if len(rtl) != len(golden):
        return ("LEN", len(rtl), len(golden), [])
    bad = []
    for i, (r, g) in enumerate(zip(rtl, golden)):
        if signed_rtl:
            r = sign23(r)
        if r != g:
            bad.append((i, r, g))
            if len(bad) >= 5:
                break
    if not bad:
        return None
    n_bad = sum(1 for r, g in zip(rtl, golden)
                if (sign23(r) if signed_rtl else r) != g)
    return ("VAL", n_bad, bad)


@cocotb.test()
async def w1_stage_cmp(dut):
    T.Clock(dut.clk, 10, unit="ns").start()
    await T.reset(dut)

    for f in glob.glob(os.path.join(DUMP_DIR, DUMP_PREFIX + "*.hex")):
        os.remove(f)

    prompt, exp = T.load_acvp()
    tg = next(g for g in prompt["testGroups"] if g["tgId"] == 1)
    t = tg["tests"][0]
    pk, sig = hx(t["pk"]), hx(t["signature"])
    ctx, msg = hx(t.get("context", "")), hx(t["message"])
    ps = 44
    p = M.PARAMS[ps]
    k, l = p["k"], p["l"]

    # ---------------- golden intermediates (verify path, Algorithm 8) -----
    mp = M.format_message(msg, ctx)
    rho, t1 = M.pk_decode(pk, ps)
    ctilde, z, h = M.sig_decode(sig, ps)
    assert ctilde is not None
    a_hat = M.expand_a(rho, ps)
    mu = M.shake256(M.shake256(pk, 64) + mp, 64)
    c = M.sample_in_ball(ctilde, ps)
    c_hat = M.ntt(c)
    z_hat = [M.ntt(zi) for zi in z]
    t1d_hat = [M.ntt([(x << 13) % M.Q for x in poly]) for poly in t1]
    acc = []
    for i in range(k):
        row = [0] * 256
        for j in range(l):
            row = M.poly_add(row, M.poly_pointwise_mul(a_hat[i][j], z_hat[j]))
        row = M.poly_sub(row, M.poly_pointwise_mul(c_hat, t1d_hat[i]))
        acc.append(row)
    wapp = M.intt_rows(acc)
    w1 = [[M.use_hint(h[i][j], wapp[i][j], p["gamma2"])
           for j in range(256)] for i in range(k)]
    w1enc = M.w1_encode(w1, ps)
    ctilde2 = M.shake256(mu + w1enc, M.CTILDE_LEN[ps])
    dut._log.info(f"golden: ctilde2==ctilde -> {ctilde2 == ctilde}; "
                  f"z-norm ok -> {M.poly_max_abs_inf_flat(z) < p['gamma1'] - p['beta']}")

    # ---------------- run the DUT ------------------------------------------
    rv, cyc = await T.run_verify(dut, ps, pk, sig, ctx, msg, None, 0, 0)
    # let the dump always-block (fires on the edge sampling done) settle
    for _ in range(4):
        await RisingEdge(dut.clk)
        await ReadOnly()
        await NextTimeStep()
    dut._log.info(f"DUT: result_valid={rv} cycles={cyc}")

    # ---------------- compare stage by stage -------------------------------
    checks = []

    # 1. ExpandA: a_mem row-major (r*l+s), residues [0,q)
    g_a = [x for rrow in a_hat for poly in rrow for x in poly]
    checks.append(("a (ExpandA)", read_dump("a")[: k * l * 256], g_a, False))
    # 2. z unpack: signed, stored mod 2^23
    g_z = [x & ((1 << 23) - 1) for poly in z for x in poly]
    checks.append(("z (BIT_UNPACK)", read_dump("z"), g_z, False))
    # 3. t1 unpack from pk
    g_t1 = [x for poly in t1 for x in poly]
    checks.append(("t1 (pk decode)", read_dump("t1"), g_t1, False))
    # 4. hint unpack
    g_h = [x for poly in h for x in poly]
    checks.append(("h (HINT_UNPACK)", read_dump("h"), g_h, False))
    # 5. challenge c (siball) and its NTT
    g_c = [(x & 0x7) for x in c]
    checks.append(("c (SampleInBall)", read_dump("c"), g_c, False))
    checks.append(("chat = NTT(c)", read_dump("chat"), c_hat, False))
    # 6. z_hat = NTT(z)
    g_zh = [x for poly in z_hat for x in poly]
    checks.append(("zhat = NTT(z)", read_dump("zhat"), g_zh, False))
    # 7. t1d = NTT(t1 << 13)
    g_t1d = [x for poly in t1d_hat for x in poly]
    checks.append(("t1d = NTT(t1<<13)", read_dump("t1d"), g_t1d, False))
    # 8. wacc = A*zhat - chat*t1d  (NTT domain)
    g_acc = [x for poly in acc for x in poly]
    checks.append(("wacc = A.z - c.t1d", read_dump("wacc"), g_acc, False))
    # 9. wapp = INTT(wacc)
    g_wapp = [x for poly in wapp for x in poly]
    checks.append(("wapp = INTT(wacc)", read_dump("wapp"), g_wapp, False))
    # 10. w1 = UseHint(h, wapp)
    g_w1 = [x for poly in w1 for x in poly]
    checks.append(("w1 = UseHint", read_dump("w1"), g_w1, False))
    # 11. w1enc bytes
    checks.append(("w1enc bytes", read_dump("w1enc"), list(w1enc), False))
    # 12. mu and ctilde registers (VPI; binstr is X-safe for never-written
    # upper bits — ctilde_r only has its low clen*8 bits written)
    def reg_bytes(name, nbytes):
        s = getattr(dut, name).value.binstr[-nbytes * 8:]
        return [int(s[(nbytes - 1 - i) * 8:(nbytes - i) * 8], 2)
                for i in range(nbytes)]
    mu_rtl = reg_bytes("mu_r", 64)
    ct_rtl = reg_bytes("ctilde_r", 32)
    tr_rtl = reg_bytes("tr_r", 64)
    # register checks are independent of the memory-stage ordering
    reg_checks = [("tr", tr_rtl, list(M.shake256(pk, 64)), False),
                  ("mu", mu_rtl, list(mu), False),
                  ("ctilde", ct_rtl, list(ctilde), False)]

    first_bad = None
    all_checks = checks + reg_checks
    for name, rtl, golden, signed in all_checks:
        res = cmp_stage(dut, name, rtl, golden, signed)
        if res is None:
            dut._log.info(f"  MATCH  {name}")
        else:
            kind = res[0]
            if kind == "LEN":
                dut._log.error(f"  DIVERGE {name}: length rtl={res[1]} "
                               f"golden={res[2]}")
            else:
                samples = ", ".join(f"[{i}] rtl={r} gold={g}"
                                    for i, r, g in res[2])
                dut._log.error(f"  DIVERGE {name}: {res[1]} mismatches; "
                               f"first: {samples}")
            if first_bad is None:
                first_bad = name
            if (name, rtl, golden, signed) in checks:
                break  # memory stages are sequential; stop at first divergence

    if first_bad is None:
        dut._log.info("ALL STAGES MATCH — divergence must be in the final "
                      "SHAKE256(mu||w1enc) compare itself")
        assert rv == 1, "all stages match but result_valid=0"