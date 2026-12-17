"""Repro: tgId=3 (ML-DSA-65 external) hangs the verify FSM.

Polls dbg_state (only driven with OPENMLODSA_DEBUG) and prints every state
transition plus a heartbeat, so the stuck state is visible without waiting
for the full watchdog.
"""

import cocotb
from cocotb.triggers import RisingEdge, ReadOnly, NextTimeStep

import test_mldsa_verify_top as T

STATE_NAMES = {}


@cocotb.test()
async def tg3_repro(dut):
    T.Clock(dut.clk, 10, unit="ns").start()
    await T.reset(dut)
    prompt, exp = T.load_acvp()
    tg = next(g for g in prompt["testGroups"] if g["tgId"] == 3)
    t = tg["tests"][0]
    pk, sig = T.hx(t["pk"]), T.hx(t["signature"])
    ctx, msg = T.hx(t.get("context", "")), T.hx(t["message"])
    dut._log.info(f"repro tg3 tcId={t['tcId']} ps=65 "
                  f"ctxlen={len(ctx)} msglen={len(msg)}")

    run_task = cocotb.start_soon(
        T.run_verify(dut, 65, pk, sig, ctx, msg, None, 0, 0))

    last_state = None
    same_count = 0
    for i in range(3_000_000):
        await RisingEdge(dut.clk)
        await ReadOnly()
        try:
            st = int(dut.dbg_state.value)
        except ValueError:
            st = -1
        if run_task.done():
            break
        if st != last_state:
            dut._log.info(f"cyc={i} state {last_state} -> {st}")
            last_state = st
            same_count = 0
        else:
            same_count += 1
            if same_count == 500_000:
                try:
                    pu_st = int(dut.u_pu.state.value)
                    pu_busy = int(dut.u_pu.busy.value)
                    pu_done = int(dut.u_pu.done.value)
                    pu_err = int(dut.u_pu.err.value)
                    pu_iv = int(dut.u_pu.out_coeff_valid.value)
                    ph = int(dut.ph_r.value)
                    ht = int(dut.ht.value)
                    fc_ = int(dut.fc.value)
                    hk_ = int(dut.hk.value)
                    b_sig_ = int(dut.b_sig.value)
                    dut._log.error(
                        f"STUCK state={st} ph={ph} pu.state={pu_st} "
                        f"busy={pu_busy} done={pu_done} err={pu_err} "
                        f"coeff_valid={pu_iv} ht={ht} fc={fc_} hk={hk_} "
                        f"b_sig={b_sig_}")
                except ValueError as e:
                    dut._log.error(f"STUCK state={st} (probe failed: {e})")
                break
        await NextTimeStep()

    if not run_task.done():
        run_task.kill()
        dut._log.error("repro timed out")
    else:
        exc = run_task.exception()
        dut._log.info(f"run_verify finished: exc={exc}")