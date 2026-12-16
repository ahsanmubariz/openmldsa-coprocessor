# ADR-0001: Clean-room rewrite, not a fork of ML-DSA-OSH

- Status: accepted (2026-12-16)
- Deciders: project maintainer (this record written autonomously per BRIEF.md M0 gate)
- Related: BRIEF.md §3 (reuse decision), §9 open item 1

## Context

BRIEF.md §3 sets a Phase-0 gate: fork KU Leuven ML-DSA-OSH only if all three
hold — (1) its simulation passes ACVP vectors, (2) Yosys synthesizes it once
the VHDL Keccak is swapped for Verilog, (3) license chain clean. Otherwise
write fresh, using OSH and Caliptra Adams Bridge as architecture references.

Evaluation performed 2026-12-16 on the cloned repo (commit as of clone date):

1. **ACVP: unproven.** The repo ships its own KAT vectors and a Verilator CI
   smoke path, but no ACVP run is recorded. Gate condition 1 fails as stated
   ("passes the ACVP vectors" — not evidenced).
2. **Keccak is VHDL** (`common/`, per the brief and repo layout). Replacing
   it means touching the core's hash/sampler plumbing — the single most
   load-bearing block — anyway.
3. **License chain: clean but mixed.** MIT (KU Leuven 2025) with Apache-2.0
   portions inherited from GMU/CERG (Beckwith) listed in NOTICE across ~16
   files (combined_top.v, decoder.v, sampler_*.v, rejection_*.v, ...). A fork
   would carry dual-license attribution into every derived file.

Meanwhile this project now owns something the fork path lacks: a golden model
validated against **1020/1020 NIST ACVP vectors and 1138/1138 Wycheproof
cases** for all three parameter sets (see scripts/run_acvp.py,
scripts/run_wycheproof.py), plus frozen vector files and block contracts
(docs/block_contracts.md) that make a fresh implementation verifiable block
by block from day one.

## Decision

**Clean-room rewrite** following BRIEF.md §4 architecture, with ML-DSA-OSH and
Adams Bridge consulted as *architecture* references only. No OSH code is
copied; consequently no MIT notice is required in file headers. A
`LICENSES/` note records the evaluation sources and their licenses for
attribution hygiene.

## Consequences

- (+) Single Apache-2.0 license chain (with patent grant) for all project code.
- (+) Every block is test-driven against NIST-validated vectors before
  integration; no inherited assumptions to audit.
- (+) Freedom to choose the folded-Keccak/byte-stream-sampler architecture the
  brief specifies, instead of retrofitting OSH's.
- (−) More upfront work than a fork would have been (mitigated: blocks are
  built in parallel against frozen contracts).
- (−) Architecture-level mistakes in the references are not inherited — but
  ACVP+Wycheproof gating catches functional ones.
- Gate condition re-evaluation: if a future OSH release demonstrates a full
  ACVP pass with a Verilog Keccak, a merge/re-reference could be revisited
  before M4; not before.