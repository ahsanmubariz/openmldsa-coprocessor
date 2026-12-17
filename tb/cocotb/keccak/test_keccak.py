"""Cocotb testbench for rtl/core/keccak.v (folded Keccak-f[1600], SHAKE sponge).

Replays every case in vectors/keccak_shake.json for both modes, plus a
randomized test with fresh random messages cross-checked against Python's
hashlib.shake_128 / hashlib.shake_256.
"""

import hashlib
import json
import os
import random

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge, ReadOnly, NextTimeStep

VEC_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "..", "vectors")


async def reset(dut):
    dut.rst_n.value = 0
    dut.start.value = 0
    dut.msg_valid.value = 0
    dut.msg_last.value = 0
    dut.shake128.value = 0
    dut.out_bytes.value = 0
    dut.msg_byte.value = 0
    for _ in range(4):
        await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk)


S_ABSORB = 1  # keccak.v FSM encoding: absorber idle, will accept a byte


async def drive_msg(dut, msg):
    """Stream msg bytes; the engine has no back-pressure, so present each
    byte only when the absorber is idle (phase == S_ABSORB). A zero-length
    message is a single msg_valid+msg_last cycle."""
    n = len(msg)
    # Wait for a settled absorber-idle cycle (ReadOnly => post-NBA values).
    # Driving directly after ReadOnly is illegal in cocotb 2.x, so advance
    # to the next timestep (mid-cycle) and drive there; the engine samples
    # at the following rising edge, by which time phase is guaranteed still
    # S_ABSORB (only our own drive can change it).
    async def wait_absorb():
        while True:
            await RisingEdge(dut.clk)
            await ReadOnly()
            if int(dut.phase.value) == S_ABSORB:
                break
        await NextTimeStep()

    if n:
        for i in range(n):
            await wait_absorb()
            dut.msg_valid.value = 1
            dut.msg_byte.value = msg[i]
            if i == n - 1:
                dut.msg_last.value = 1
            await RisingEdge(dut.clk)  # acceptance edge
            dut.msg_valid.value = 0
            dut.msg_last.value = 0
            dut.msg_byte.value = 0
    else:
        # zero-length message: msg_last with no msg_byte (no preceding bytes)
        await wait_absorb()
        dut.msg_valid.value = 0
        dut.msg_last.value = 1
        await RisingEdge(dut.clk)  # acceptance edge
        dut.msg_last.value = 0


async def run_case(dut, shake128, msg, outlen):
    """Run one Keccak SHAKE case; return the squeezed bytes."""
    # ensure a writable region (previous case may have ended in ReadOnly)
    await NextTimeStep()
    # start pulse (latches mode + out_bytes)
    dut.start.value = 1
    dut.shake128.value = 1 if shake128 else 0
    dut.out_bytes.value = outlen
    await RisingEdge(dut.clk)
    dut.start.value = 0

    await drive_msg(dut, msg)

    # squeeze: collect outlen bytes, check ordering / handshake
    got = bytearray()
    done_seen = False
    out_valid_seen = 0
    cycles = 0
    while not done_seen:
        await RisingEdge(dut.clk)
        await ReadOnly()
        cycles += 1
        if cycles > 2_000_000:
            raise TimeoutError("keccak did not finish")
        if dut.done.value:
            done_seen = True
            assert len(got) == outlen, "done before all out_bytes emitted"
            assert not dut.busy.value, "busy still high during done"
        elif not dut.busy.value:
            assert False, "busy dropped before done"
        if dut.out_valid.value:
            assert not done_seen, "out_valid after done pulse"
            assert len(got) < outlen, "more out_bytes than requested"
            got.append(int(dut.out_byte.value))
            out_valid_seen += 1
    assert out_valid_seen == outlen, "wrong number of out_valid cycles"
    assert len(got) == outlen
    # one more cycle: stream must be quiet after done
    await RisingEdge(dut.clk)
    await ReadOnly()
    assert not dut.out_valid.value, "out_valid asserted after done"
    assert not dut.busy.value, "busy high after done"
    return bytes(got)


@cocotb.test()
async def test_vectors(dut):
    Clock(dut.clk, 10, unit="ns").start()
    await reset(dut)
    with open(os.path.join(VEC_DIR, "keccak_shake.json")) as f:
        cases = json.load(f)
    for idx, v in enumerate(cases):
        msg = bytes.fromhex(v["msg"])
        outlen = int(v["outlen"])
        expect = bytes.fromhex(v["expect"])
        shake128 = v["mode"] == "128"
        got = await run_case(dut, shake128, msg, outlen)
        assert got == expect, (
            f"vector {idx} (mode {v['mode']}, |msg|={len(msg)}, "
            f"outlen={outlen}): mismatch"
        )
        dut._log.info(f"vector {idx} OK (mode {v['mode']})")


@cocotb.test()
async def test_random(dut):
    Clock(dut.clk, 10, unit="ns").start()
    await reset(dut)
    rng = random.Random(0xD05A)
    # lengths spanning rate boundaries (168 / 136) and zero
    lengths = [0, 1, 135, 136, 137, 167, 168, 169, 335, 336, 337]
    lengths += [rng.randrange(0, 2000) for _ in range(4)]
    for t in range(len(lengths)):
        shake128 = rng.random() < 0.5
        mlen = lengths[t]
        msg = bytes(rng.randrange(256) for _ in range(mlen))
        outlen = rng.choice([1, 8, 100, 168, 169, 272, 336, 512, 1024])
        if shake128:
            expect = hashlib.shake_128(msg).digest(outlen)
        else:
            expect = hashlib.shake_256(msg).digest(outlen)
        got = await run_case(dut, shake128, msg, outlen)
        assert got == expect, (
            f"random case {t} (shake128={shake128}, |msg|={mlen}, "
            f"outlen={outlen}): mismatch"
        )
        dut._log.info(f"random case {t} OK")


@cocotb.test()
async def test_done_ordering_extra(dut):
    """Explicit handshake check: done is exactly one cycle after the last
    out_byte, busy spans the whole operation, back-to-back runs work."""
    Clock(dut.clk, 10, unit="ns").start()
    await reset(dut)
    msg = bytes(range(64))
    for trial in range(2):
        shake128 = trial == 0
        outlen = 40
        dut.start.value = 1
        dut.shake128.value = 1 if shake128 else 0
        dut.out_bytes.value = outlen
        await RisingEdge(dut.clk)
        dut.start.value = 0
        await drive_msg(dut, msg)

        seen = []  # (out_valid, done, busy) per cycle
        cycles = 0
        while True:
            await RisingEdge(dut.clk)
            await ReadOnly()
            cycles += 1
            if cycles > 100_000:
                raise TimeoutError("hang")
            seen.append((int(dut.out_valid.value), int(dut.done.value),
                         int(dut.busy.value)))
            if dut.done.value:
                break
        await NextTimeStep()  # leave ReadOnly region before driving start
        ov = [s[0] for s in seen]
        dn = [s[1] for s in seen]
        assert sum(ov) == outlen
        assert sum(dn) == 1
        last_ov = max(i for i, v in enumerate(ov) if v)
        done_idx = dn.index(1)
        assert done_idx == last_ov + 1, "done not exactly one cycle after last out_byte"
        # busy high across the busy window
        assert all(seen[i][2] for i in range(done_idx)), "busy gap before done"