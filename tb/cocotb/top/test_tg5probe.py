"""Standalone probe: tgId=5 tcId=61 (ML-DSA-87, expected FAIL).

The 6-group sweep returned result_valid=1 for this vector (want 0). This
probe runs it alone after a fresh reset and dumps the RTL flags, to tell
state leakage between sweep tests apart from a genuine -87 pipeline bug.

  rm -rf sim_build && make SIM=icarus MODULE=test_tg5probe DEBUG_DUMP=1
"""

import os

import cocotb
from cocotb.triggers import RisingEdge, ReadOnly, NextTimeStep

import test_mldsa_verify_top as T


def hx(s):
    return bytes.fromhex(s) if s else b""


@cocotb.test()
async def tg5_probe(dut):
    T.Clock(dut.clk, 10, unit="ns").start()
    await T.reset(dut)

    prompt, exp = T.load_acvp()
    tg = next(g for g in prompt["testGroups"] if g["tgId"] == 5)
    t = next(t for t in tg["tests"] if t["tcId"] == 61)
    pk, sig = hx(t["pk"]), hx(t["signature"])
    ctx, msg = hx(t.get("context", "")), hx(t["message"])
    want = exp[(5, 61)]
    dut._log.info(f"probe tg5 tcId=61 ps=87 want={want} "
                  f"pk={len(pk)}B sig={len(sig)}B ctx={len(ctx)}B "
                  f"msg={len(msg)}B")

    run_task = cocotb.start_soon(
        T.run_verify(dut, 87, pk, sig, ctx, msg, None, 0, 0))
    # state-transition trace (dbg_state driven under OPENMLODSA_DEBUG)
    last_state = None
    cyc = 0
    while not run_task.done():
        await RisingEdge(dut.clk)
        await ReadOnly()
        try:
            st = int(dut.dbg_state.value)
            if st != last_state:
                dut._log.info(f"cyc={cyc} state {last_state} -> {st}")
                last_state = st
        except ValueError:
            pass
        await NextTimeStep()
        cyc += 1
    rv = run_task.result()[0] if run_task.exception() is None else None
    cyc = run_task.result()[1] if run_task.exception() is None else None

    flags = {}
    for name in ("len_err", "z_err", "h_err", "illegal_mu", "c_match"):
        try:
            flags[name] = int(getattr(dut, name).value)
        except ValueError:
            flags[name] = "?"
    dut._log.info(f"probe: result_valid={rv} want={want} cycles={cyc} "
                  f"flags={flags}")

    # WE loop counters: did all k=8 polys iterate?
    for name in ("lp", "b_we", "b_w1", "b_sig", "b_z", "b_a", "cc", "fc"):
        try:
            dut._log.info(f"{name} = {int(getattr(dut, name).value)}")
        except ValueError:
            dut._log.info(f"{name} = unreadable")

    # register dumps vs golden model
    import sys, json
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "model"))
    import mldsa_ref as M

    def reg_bytes(name, nbytes):
        s = getattr(dut, name).value.binstr[-nbytes * 8:]
        return [int(s[(nbytes - 1 - i) * 8:(nbytes - i) * 8], 2)
                for i in range(nbytes)]

    mp = M.format_message(msg, ctx)
    gold_tr = M.shake256(pk, 64)
    gold_mu = M.shake256(gold_tr + mp, 64)
    gold_ct = M.sig_decode(sig, 87)[0]
    gold_tr, gold_mu, gold_ct = list(gold_tr), list(gold_mu), list(gold_ct)
    for name, gold in (("tr_r", gold_tr), ("mu_r", gold_mu),
                       ("ctilde_r", gold_ct)):
        rtl = reg_bytes(name, 64)
        bad = [(i, r, g) for i, (r, g) in enumerate(zip(rtl, gold)) if r != g]
        dut._log.info(f"{name}: {'MATCH' if not bad else str(len(bad)) + ' bad; first ' + str(bad[:3])}")
    # w1enc_buf is an array (no VPI read) — use the done-time $writememh dump
    try:
        w1e_dump = []
        with open("/tmp/oml_dbg_w1enc.hex") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("//") and "x" not in line.lower():
                    w1e_dump.append(int(line, 16))
        # recompute golden w1enc via the model's verify path
        rho87, t187 = M.pk_decode(pk, 87)
        ct87, z87, h87 = M.sig_decode(sig, 87)
        a87 = M.expand_a(rho87, 87)
        mu87 = M.shake256(M.shake256(pk, 64) + mp, 64)
        c87 = M.sample_in_ball(ct87, 87)
        ch87 = M.ntt(c87)
        zh87 = [M.ntt(zz) for zz in z87]
        t1d87 = [M.ntt([(xx << 13) % M.Q for xx in pp]) for pp in t187]
        acc87 = []
        for i in range(8):
            row = [0]*256
            for j in range(7):
                row = M.poly_add(row, M.poly_pointwise_mul(a87[i][j], zh87[j]))
            row = M.poly_sub(row, M.poly_pointwise_mul(ch87, t1d87[i]))
            acc87.append(row)
        wa87 = M.intt_rows(acc87)
        w187 = [[M.use_hint(h87[i][j], wa87[i][j], M.PARAMS[87]["gamma2"])
                 for j in range(256)] for i in range(8)]
        gold_w1enc = list(M.w1_encode(w187, 87))
        n_match = sum(1 for i in range(min(len(w1e_dump), 128))
                      if w1e_dump[i] == gold_w1enc[i])
        dut._log.info(f"w1enc dump: {len(w1e_dump)} non-X bytes; "
                      f"first-128 vs golden poly0: {n_match}/128 match; "
                      f"golden[:8]={gold_w1enc[:8]} dump[:8]={w1e_dump[:8]}")
    except Exception as e:
        dut._log.info(f"w1enc dump unreadable ({type(e).__name__}: {e})")

    assert bool(rv) == want, f"standalone: got {rv}, want {want}"