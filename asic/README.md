# ASIC hardening (M5) — planned

Flow: **LibreLane 3.0.x** (pin 3.0.17; move to 3.1 once final), Docker now /
Nix later. PDK: **sky130** first (most documented open-flow examples);
re-evaluate IHP sg13g2 after block-level area numbers exist (BRIEF §5).

Plan per BRIEF M5:
1. Harden `ntt` and `keccak` blocks first on sky130 → real area/timing.
2. Then full core with SRAM macros: DRC/LVS clean, STA met at target clock
   (≥ 50 MHz on 130 nm PDK), gate-level sim passes a vector subset
   (same cocotb tests, post-PnR netlist).

Planned contents:
- `librelane/config.yaml` per block + top; `macros/` for SRAM macro wrappers
  (`mem_wrap.v` `ASIC` branch instantiates the PDK 1R1W macro).
- SRAM choices to evaluate: sky130 SRAM macros (1-2 KB each; A-matrix at
  -87 ≈ 41 KB => many macros or register-file fallback — measure).

Open (BRIEF §9/§10): shuttle calendars 2026-27 unconfirmed for IHP,
ChipFoundry, wafer.space Run 3; sky130 ChipFoundry adds unpublished DRC
rules — submit early.