# Register map (v1, Wishbone B4 classic slave)

Status: **draft** — final register behavior lands with the M2 top-level.
Bus: Wishbone B4 classic slave, 32-bit data. FPGA host reaches it through a
UART→Wishbone bridge (M4); LiteX/VexRiscv only if an SoC demo is needed.

Security rules encoded here (BRIEF §6): sk slots are write-only-never-readable
over the bus; deterministic-sign command and debug readback are disabled when
`debug_en`/`test_mode` is low; one generic error code with constant timing.

| Offset | Name | Access | Reset | Description |
|--------|------|--------|-------|-------------|
| 0x00 | ID0 | RO | — | Chip ID part 0 (0x4F4D4C44 "OMLD") |
| 0x04 | ID1 | RO | — | Chip ID part 1 (version/param support bits: bit0 -44, bit1 -65, bit2 -87) |
| 0x08 | STATUS | RO | 0 | bit0 BUSY, bit1 DONE, bit2 ERROR (generic; no sub-codes on the bus), bit3 SELFTEST_OK |
| 0x0C | CTRL | WO | 0 | bit0 START, bit1 ZEROIZE (secure erase of all key slots + working mem), bit2 ABORT |
| 0x10 | CMD | WO | 0 | Opcode: 1=KEYGEN, 2=SIGN_DETERMINISTIC (test_mode only), 3=SIGN_HEDGED, 4=VERIFY, 5=SELFTEST |
| 0x14 | PARAM_SET | RW | 0 | 44 / 65 / 87 (encoded 0/1/2); locked while BUSY |
| 0x18 | KEY_SLOT | RW | 0 | Key slot select (0..3). Writes to slot data ports target this slot. |
| 0x1C..0x3C | KEY_DATA[0..8] | WO | 0 | Key slot data window (write-only; reads return 0 — sk never readable) |
| 0x40 | MSG_LEN | WO | 0 | Message length in bytes (M′ built internally: 0x00‖len(ctx)‖ctx‖M) |
| 0x44 | MSG_CTX_LEN | WO | 0 | ctx length (≤ 255) |
| 0x48 | MSG_FIFO_W | WO | 0 | Message stream write port (push bytes; auto-padded per M′) |
| 0x4C | RESULT_FIFO_R | RO | 0 | Result stream read port (pop bytes; underrun → generic ERROR) |
| 0x50 | RND_IN | WO | 0 | Hedged-sign `rnd` input window (32 B) from external TRNG; ignored when low |
| 0x54 | LIFECYCLE | RW* | 0 | bit0 debug_en, bit1 test_mode (*write-once-locked per lifecycle policy, v2 FSM) |
| 0x58 | CYCLES_LO/HI | RO | 0 | Cycle counter of the last completed operation (perf record) |

Conventions:
- All multi-byte windows are little-endian, matching FIPS 204 byte order.
- ERROR is a single generic bit — no fault-observable sub-codes on the bus
  (constant-timing error path, BRIEF §6).
- ZEROIZE wipes key slots and working memory with a data-independent schedule.

Open items for M2: whether VERIFY streams the signature through MSG_FIFO or a
dedicated SIG window (draft: dedicated, since sig length is param-dependent
but known); selftest opcode coverage (M3 verify-after-sign checks).