# Security posture (v1)

## The one-sentence version

**OpenMLDSA v1 is an unprotected reference design. It claims no
side-channel security of any kind.** Do not use it to protect real keys.

## v1 baseline (what v1 *does* commit to)

| Topic | v1 behavior |
|---|---|
| Control flow | Data-independent schedule. The only variable iteration count is the signing rejection loop, which is public by design (Fiat-Shamir with aborts). One generic error code, constant-time error path. |
| Signing | Hedged mode is the default: `rnd` comes from an external TRNG input port. Deterministic signing (`rnd` = 0^32) exists only as a test-mode command, gated by the `test_mode`/`debug_en` lifecycle input, for KAT replay. |
| Fault | Verify-after-sign before releasing a signature (duplicate z / r0 / ct0 / hint-weight checks). Zeroize on any error. |
| Keys | Key slots/handles; `sk` is never readable over the bus. Zeroize command; zeroize on abort/reset. |
| Side channel | **None claimed.** Keccak state, NTT/INTT, samplers and comparisons all leak by design in v1. |
| Entropy | TRNG/DRBG are external inputs in v1 with a defined interface (no on-chip source, no SP 800-90B/90A claims). |
| Lifecycle | `debug_en` / `test_mode` input disables deterministic mode and debug readback when low. Full lifecycle state machine is v2+. |

## v2+ (planned, not implemented)

First-order masking of: key unpacking, c·s1, NTT/INTT, samplers,
comparisons. NTT shuffling as defense in depth. On-chip SP 800-90B entropy
source + SP 800-90A DRBG with health tests. Fault sensors (glitch/clock).
Rejection-sampling blinding. TVLA qualification (fixed-vs-random on
ChipWhisperer CW305/CW310 + Artix-7; FPGA leakage is *not* representative
of silicon — stated explicitly). Formal information-flow / constant-time
proofs for small blocks.

## Known attacks to read before v2 work

(Identifiers from search summaries — read the actual papers before relying
on any claim; this list is a reading queue, not verified fact.)

- Secret-key unpacking: single-trace attacks on unpacking (ePrint 2023/1931).
- c·s1 / z: template attacks (ePrint 2024/512).
- Adams Bridge: CPA against Caliptra's ML-DSA hardware (ePrint 2025/009);
  2026 reports that its partial masking is bypassable.
- Fault: deterministic signing (ePrint 2023/1074), skipping the rejection
  test (ePrint 2025/195), loop-abort (TCHES 2023).

## Certification

Not on any certification path. No CAVP, FIPS 140-3, or CC claims. The ACVP
vector runs in this repo validate *functional* correctness of the reference
model and RTL against NIST vectors — they are not, and must never be
presented as, a CAVP submission.