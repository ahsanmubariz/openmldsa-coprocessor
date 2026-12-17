# M4 Validation Closeout

**Scope:** software validation only (no FPGA/ASIC — see ADR scope decision, 2026-12-17).
**DUT revision:** master `79e1a1f` (2026-12-17).
**Toolchain:** Icarus Verilog 12.0 + cocotb 2.1 (functional sims); Verilator 5.032 (lint only — sim requires >= 5.036, unavailable on this box, so the "both simulators" leg of BRIEF M4 is realized as Icarus functional + Verilator lint per the scope decision).
**Parameter sets:** ML-DSA-44 / -65 / -87.

## 1. Validation matrix

| Suite | Vectors | Result | Evidence |
|---|---|---|---|
| Verilator lint (`--lint-only -Wall`, all RTL files) | 14 files | **GREEN** (exit 0) | `make lint` @ 79e1a1f |
| Golden model vs ACVP (M0 gate) | full ACVP set | **GREEN** | `make acvp` (scripts/run_acvp.py), banked at b30f677 |
| ACVP keyGen (Icarus, DUT) | 75 (3 groups × 25) | **GREEN 75/75 byte-exact** + golden crosscheck 75/75 | tb/cocotb/keygen_top (results.xml failures=0) |
| ACVP sigVer (Icarus, DUT) | 135 (9 groups × 15: external tg1/3/5 + internal tg7–12) | **GREEN 135/135** (re-run after empty-msg fix, zero regression) | /tmp/acvp_rerun.log (2026-12-17), tb/cocotb/top |
| ACVP sigGen Stage A (Icarus, DUT) | 18 in-scope groups × 1 vec | **GREEN 18/18 byte-exact**; golden crosscheck 9/9; DUT-sigma re-verify 18/18; negatives 4/4 | /tmp/sign_top_master.log (SIGN_EXIT=0), tb/cocotb/sign_top |
| ACVP sigGen full sweep | 270 (15 vec/group) | **RUNNING** (overnight, started 2026-12-17 ~17:10 local) | /tmp/siggen_full.log |
| Wycheproof verify -44 | 180 | **GREEN 180/180** (incl. tcId=17 hints-padding + tcId=122/123/124 empty-msg, both fixed) | /tmp/wycheproof_fix.log |
| Wycheproof verify -65 / -87 | 220 + 220 | **RUNNING** (same run as -44) | /tmp/wycheproof_fix.log |

Negative / error-path coverage (BRIEF M4 requirement):
- Wycheproof invalid vectors (malformed pk/sig/hints/ctx, wrong-result cases) — ~2/3 of the 620-vector set; generic-error contract per BRIEF §6.
- ACVP expected-FAIL sigVer vectors (45 of 135 in-scope groups' tests expect rejection).
- Sign negative tests 4/4: fault injection, deterministic-rnd gate, mu_en gate, fault-ignored — error + zeroize, no sigma bytes emitted.
- Verify error paths: len_err (pk/ctx/sig length), err latch (9573f44), c_match reject.

## 2. Cycle counts (Icarus, measured)

Averages per operation (10 ns clock):

| Operation | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| KeyGen | 78.3k | 126.9k | 193.5k |
| Sign (18-group avg) | 529.8k | 1,333.2k | 1,574.3k |
| Verify, external iface | 142.6k | 219.3k | 339.8k |
| Verify, internal iface (mu inject) | 137.0k | 214.2k | 334.2k |

Verify internal is slightly cheaper: mu injection skips the M'-hash keccak session.
Sign per-group detail (Stage A): tg1-44 443,724 · tg3-65 652,095 · tg5-87 2,987,570 · tg7-44 442,368 · tg8-44 442,369 · tg9-65 3,589,282 · tg10-65 1,085,239 · tg11-87 2,364,012 · tg12-87 1,124,896 · tg13-44 343,819 · tg15-65 943,913 · tg17-87 1,338,824 · tg19-44 546,003 · tg20-44 960,542 · tg21-65 1,085,239 · tg22-65 643,353 · tg23-87 918,359 · tg24-87 711,851. (Rejection-sampling retry counts dominate the spread.)

## 3. Defects found and fixed during validation (chronological)

| Defect | Symptom | Fix |
|---|---|---|
| pointwise stray-result RMW, keccak absorb byte loss | datapath corruption | pre-M2 block fixes |
| -87 vacuous pass (S_Z→S_T lp not reset) | expected-FAIL vectors passed | lp reset + `!==` harden compare |
| mu-mode keccak session started in injection mode | FSM hang on first tg7 test | 771e0ab (hash path only) |
| tcId=17 hints non-zero padding accepted | wycheproof invalid accepted | 9573f44 (err latch in all S_SIG_H phases) |
| Zero-length message mu corruption | wycheproof tcId=122/123/124 valid rejected | 32b8d44 (S_MU ph=4 `msg_last`-only branch + TB valid=0/last=1 terminator) |
| Sign: s_cnt not reset S_YN→S_MV | rejection-retry column corruption | sign bring-up fix |
| Sign: negct0 = abs(ct0) not −ct0 | MakeHint operand wrong | `~ct0+1` unconditional |
| Sign: sklen_r[11:0] truncation | -87-only false len_err (sklen 4896 needs bit 12) | widened to 13 bits |
| TB: 256-byte ctx vs 8-bit ctx_len port | cocotb ValueError | bf0e7b7 (structurally undrivable → empty ctx, expect reject) |
| TB: malformed-pklen groups hard-asserted | abort on 4 groups/file | 6f0d731 (drive like normal, len_err flags) |

Hint-strictness decision: canonicalize (reject non-zero trailing bytes in h encoding) — user decision "B", 2026-12-17.

## 4. Outstanding items

- [ ] Wycheproof -65/-87 legs complete → expect 620/620 (fills §1 rows).
- [ ] Full sigGen 270-vec sweep completes → expect 270/270 byte-exact (fills §1 row).
- [ ] Final matrix sign-off commit updating this doc.