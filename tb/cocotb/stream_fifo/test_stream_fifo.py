"""cocotb tests for stream_fifo: valid-only push, ready-pop, non-power-of-2
depth wrap, level/empty tracking, and the no-overflow sizing invariant.

Timing pattern (Icarus-safe):
  drive -> await RisingEdge (edge applies stimulus)
        -> await ReadOnly  (NBA-updated regs settled; reads only here)
        -> await NextTimeStep (back to a writable region for next drive)
Writing while in ReadOnly raises RuntimeError; reading registered values
immediately after RisingEdge races the NBA update on Icarus."""

import random

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import RisingEdge, ReadOnly, NextTimeStep

DEPTH = 352  # matches the DUT default; keep in sync


async def step(dut):
    """Edge + settle; ends in a WRITABLE region (NextTimeStep)."""
    await RisingEdge(dut.clk)
    await ReadOnly()
    await NextTimeStep()


async def reset(dut):
    dut.rst_n.value = 0
    dut.push_valid.value = 0
    dut.pop_en.value = 0
    for _ in range(4):
        await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk)
    await ReadOnly()
    await NextTimeStep()


@cocotb.test()
async def empty_after_reset(dut):
    Clock(dut.clk, 10, unit="ns").start()
    await reset(dut)
    assert dut.empty.value == 1
    assert dut.pop_ready.value == 0
    assert int(dut.level.value) == 0


@cocotb.test()
async def single_push_pop(dut):
    Clock(dut.clk, 10, unit="ns").start()
    await reset(dut)
    dut.push_valid.value = 1
    dut.push_data.value = 0xA5
    await step(dut)
    dut.push_valid.value = 0
    await step(dut)
    assert dut.pop_ready.value == 1
    assert dut.pop_data.value == 0xA5
    dut.pop_en.value = 1
    await step(dut)
    dut.pop_en.value = 0
    await step(dut)
    assert dut.empty.value == 1


@cocotb.test()
async def fill_to_depth_and_drain(dut):
    """Push DEPTH bytes with no pops (the sizing invariant's worst case),
    then drain and check order + level tracking."""
    Clock(dut.clk, 10, unit="ns").start()
    await reset(dut)
    sent = [v & 0xFF for v in range(DEPTH)]  # DW=8: values wrap mod 256
    dut.push_valid.value = 1
    for i, v in enumerate(sent):
        dut.push_data.value = v
        await step(dut)
        assert int(dut.level.value) == i + 1, f"level wrong at {i}"
    dut.push_valid.value = 0
    await step(dut)
    assert int(dut.level.value) == DEPTH
    got = []
    while True:
        if dut.pop_ready.value == 1:
            got.append(int(dut.pop_data.value))
            dut.pop_en.value = 1
            await step(dut)
            dut.pop_en.value = 0
        else:
            break
    assert got == sent, "data loss or reordering"
    assert dut.empty.value == 1


@cocotb.test()
async def random_interleave(dut):
    """Random push/pop interleavings; model the FIFO in Python and compare
    every accepted pop. Exercises the non-power-of-2 wrap."""
    Clock(dut.clk, 10, unit="ns").start()
    await reset(dut)
    rng = random.Random(1234)
    model = []
    seq = 0
    for _ in range(4000):
        push = rng.random() < 0.5
        want_pop = rng.random() < 0.6 and model
        dut.push_valid.value = 1 if push else 0
        if push:
            dut.push_data.value = seq & 0xFF
        do_pop = bool(want_pop) and int(dut.pop_ready.value) == 1
        # capture the combinational pop_data BEFORE the edge: after the edge
        # rptr has advanced and pop_data shows the *next* item.
        popped_val = int(dut.pop_data.value) if do_pop else None
        dut.pop_en.value = 1 if do_pop else 0
        await RisingEdge(dut.clk)
        await ReadOnly()
        if do_pop:
            assert popped_val == model[0], \
                f"pop mismatch at seq {seq}: got {popped_val} want {model[0]}"
            model.pop(0)
        if push:
            model.append(seq & 0xFF)
            seq += 1
        assert int(dut.level.value) == len(model), \
            f"level {int(dut.level.value)} != model {len(model)}"
        assert int(dut.empty.value) == (1 if not model else 0)
        await NextTimeStep()
    dut.push_valid.value = 0
    dut.pop_en.value = 0
    while model:
        assert dut.pop_ready.value == 1
        assert int(dut.pop_data.value) == model[0]
        dut.pop_en.value = 1
        await step(dut)
        dut.pop_en.value = 0
        model.pop(0)
    assert dut.empty.value == 1


@cocotb.test()
async def simultaneous_push_pop(dut):
    """Push and pop in the same cycle (cnt hold case)."""
    Clock(dut.clk, 10, unit="ns").start()
    await reset(dut)
    dut.push_valid.value = 1
    dut.push_data.value = 0x11
    dut.pop_en.value = 1  # empty -> no pop happens
    await step(dut)
    assert int(dut.level.value) == 1
    for i in range(50):
        dut.push_data.value = (0x20 + i) & 0xFF
        dut.pop_en.value = 1
        await step(dut)
        assert int(dut.level.value) == 1, "level should stay 1 under simultaneous r/w"
    dut.push_valid.value = 0
    dut.pop_en.value = 0
    await step(dut)
    assert int(dut.level.value) == 1