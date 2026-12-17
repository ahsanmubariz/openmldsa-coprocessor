"""Fast FSM debug harness for mldsa_verify_top.

Reuses the main TB's drivers but patches CYCLE_LIMIT down and adds a stall
detector, so a stuck FSM is reported quickly instead of after the full
watchdog. A monitor coroutine prints (cycle, state_r, ph_r) on every state
change and probes the active block's key signals. Runs one external
ML-DSA-44 verify.

  make SIM=icarus MODULE=test_dbg
"""

import asyncio

import cocotb
from cocotb.triggers import RisingEdge, ReadOnly, NextTimeStep

import test_mldsa_verify_top as T

# watchdog backstop (the stall detector usually fires first)
T.CYCLE_LIMIT = 800_000

# cancel the run after this many cycles with no (state, ph) change
STALL_LIMIT = 200_000

STATE_NAMES = {
    0: "IDLE", 1: "PK", 2: "T1", 3: "TR", 4: "MU_SEL", 5: "MU",
    6: "MU_INJ", 7: "SIG_CAP", 8: "SIG_C", 9: "SIG_Z", 10: "SIG_H",
    11: "A_SEED", 13: "A_DRAIN", 14: "C_SEED", 16: "C_DRAIN",
    17: "C_NTT", 18: "Z", 19: "T", 20: "MV", 21: "INTT", 22: "HINT",
    23: "WE",
}


def sname(s):
    return STATE_NAMES.get(s, f"?{s}")


@cocotb.test()
async def dbg_one_verify(dut):
    T.Clock(dut.clk, 10, unit="ns").start()
    await T.reset(dut)

    prompt, exp = T.load_acvp()
    # first external ML-DSA-44 test (tgId == 1)
    tg = next(g for g in prompt["testGroups"] if g["tgId"] == 1)
    t = tg["tests"][0]
    pk = T.hx(t["pk"])
    sig = T.hx(t["signature"])
    ctx = T.hx(t.get("context", ""))
    msg = T.hx(t["message"])
    dut._log.info(f"dbg: pk={len(pk)}B sig={len(sig)}B ctx={len(ctx)}B "
                  f"msg={len(msg)}B")

    stop = False
    state = {"cyc": 0, "last": None, "last_change": 0}

    async def monitor():
        nonlocal stop
        pu_cv = 0   # SIG_H packunpack coeff count
        a_cv = 0    # A_SEED rejntt coeff count
        while not stop:
            await RisingEdge(dut.clk)
            await ReadOnly()
            try:
                s = int(dut.state_r.value)
                p = int(dut.ph_r.value)
            except ValueError:
                s, p = -1, -1
            key = (s, p)
            if key != state["last"]:
                state["last_change"] = state["cyc"]
                dut._log.info(f"  [cyc {state['cyc']:>7}] state={sname(s)} "
                              f"ph={p}")
                state["last"] = key
                if s == 10 and p == 0:
                    pu_cv = 0
                if s == 11 and p == 0:
                    a_cv = 0
            if s == 10:  # SIG_H: packunpack HINT_BIT_UNPACK progress
                try:
                    if int(dut.pu_coeff_valid.value) == 1:
                        pu_cv += 1
                        if pu_cv % 256 == 0:
                            dut._log.info(f"    SIG_H {pu_cv} coeffs "
                                          f"(ht={int(dut.ht.value)})")
                    if int(dut.pu_err.value) == 1:
                        dut._log.error(f"    SIG_H pu_err at {pu_cv} coeffs "
                                       f"(ht={int(dut.ht.value)})")
                    if int(dut.pu_done.value) == 1:
                        dut._log.info(f"    SIG_H pu_done at {pu_cv} coeffs")
                except Exception:
                    pass
            if s == 11:  # A_SEED: rejntt sampling through the skid FIFO
                try:
                    if int(dut.rn_coeff_valid.value) == 1:
                        a_cv += 1
                        if a_cv % 128 == 0:
                            dut._log.info(
                                f"    A_SEED {a_cv} coeffs "
                                f"(cc={int(dut.cc.value)} "
                                f"fifo_empty={int(dut.fifo_empty.value)})")
                    if int(dut.rn_done.value) == 1:
                        dut._log.info(
                            f"    A_SEED rn_done at {a_cv} coeffs "
                            f"(k_seen={int(dut.k_seen.value)})")
                except Exception:
                    pass
            await NextTimeStep()
            state["cyc"] += 1
            if (not stop and not verify_task.done()
                    and state["cyc"] - state["last_change"] > STALL_LIMIT):
                dut._log.error(
                    f"STALL: {STALL_LIMIT} cycles with no state change at "
                    f"state={sname(s)} ph={p} (cyc {state['cyc']})")
                stop = True
                verify_task.cancel()

    verify_task = cocotb.start_soon(
        T.run_verify(dut, 44, pk, sig, ctx, msg, None, 0, 0))
    mon = cocotb.start_soon(monitor())

    try:
        rv, cyc = await verify_task
        # dump error flags on completion
        try:
            flags = {
                "len_err": int(dut.len_err.value),
                "z_err":   int(dut.z_err.value),
                "h_err":   int(dut.h_err.value),
                "illegal_mu": int(dut.illegal_mu.value),
                "c_match": int(dut.c_match.value),
            }
            dut._log.info(f"dbg: DONE result_valid={rv} cycles={cyc} "
                          f"flags={flags}")
        except Exception:
            dut._log.info(f"dbg: DONE result_valid={rv} cycles={cyc} "
                          f"(flags unreadable)")
    except asyncio.CancelledError:
        dut._log.warning("dbg: cancelled (stall detected)")
    except AssertionError as e:
        dut._log.error(f"dbg: STUCK -> {e}")
    except Exception as e:
        dut._log.error(f"dbg: unexpected {type(e).__name__}: {e}")
    finally:
        stop = True
        mon.cancel()