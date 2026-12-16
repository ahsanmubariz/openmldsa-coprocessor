# OpenMLDSA

Open-source **ML-DSA (FIPS 204) secure co-processor**: synthesizable
Verilog RTL → FPGA prototype (Artix-7) → ASIC hardening (LibreLane, sky130).

> **Security posture (v1): this is an unprotected reference design.**
> It makes **no side-channel security claim** — no masking, no shuffling,
> no fault sensors, no TVLA. See [docs/security.md](docs/security.md).
> Side-channel hardening is the v2 milestone. Not for production use,
> not on any certification path.

Personal, open-source research project (single maintainer). Apache-2.0.

## Status

| Milestone | State (2026-12-16) |
|---|---|
| M0 setup + reuse gate | **done** — golden model passes 1020/1020 NIST ACVP + 1138/1138 Wycheproof cases for -44/-65/-87; ADR-0001 chose clean-room rewrite over forking ML-DSA-OSH |
| M1 building blocks | in progress — Keccak, modmul/NTT, samplers, pointwise, pack/unpack implemented in parallel against frozen contracts ([docs/block_contracts.md](docs/block_contracts.md)) |
| M2 Verify top-level | planned (build order per BRIEF: Verify → KeyGen → Sign) |
| M3 KeyGen + Sign | planned |
| M4 FPGA (Arty A7-100T) | planned |
| M5 LibreLane (sky130) | planned |
| M6 v2 (masking/TRNG/TVLA) | planned |

## Repository layout

```
rtl/core/    keccak, modmul, ntt, sampler_*, pointwise, packunpack (+ zetas.vh ROM)
rtl/mem/     mem_wrap (1R1W, 4 coeff/word, FPGA/ASIC/sim portability wrapper)
rtl/top/     top-level integration (M2+)
model/       mldsa_ref.py golden model (ACVP-validated), vector_gen.py
tb/cocotb/   per-block testbenches (Icarus; Verilator lint-only, see ADR-0002)
scripts/     run_acvp.py, run_wycheproof.py, gen_zetas_vh.py
vectors/     NIST ACVP + Wycheproof (vendored) + generated block vectors
docs/        architecture, register map, security, ADRs, block contracts
fpga/        Arty A7-100T constraints/bridge/host driver (M4)
asic/        LibreLane configs (M5)
```

## Quickstart

```bash
# tooling: verilator (lint), iverilog (sim), python venv with cocotb
export PATH=/path/to/venv/bin:$PATH     # cocotb >= 2.0 on Python 3.11-3.14

make vectors      # regenerate block vectors from the golden model
make lint         # verilator --lint-only -Wall over all RTL
make test         # all cocotb suites (SIM=icarus)
make acvp         # golden model vs NIST ACVP vectors (vectors/acvp)
make wycheproof   # golden model vs Wycheproof vectors
```

Golden model sanity check (pure Python, no deps beyond hashlib):

```python
import sys; sys.path.insert(0, "model")
import mldsa_ref as m
pk, sk = m.keygen(65)                      # ML-DSA-65
sig = m.sign(sk, b"hello", 65)             # hedged (random rnd)
assert m.verify(pk, b"hello", sig, 65)
```

## Design references

- FIPS 204 (ML-DSA), Aug 2024 — the normative spec; errata checked 2026-12-16
  (two wording fixes, no algorithm changes).
- KU Leuven [ML-DSA-OSH](https://github.com/KULeuven-COSIC/ML-DSA-OSH) (MIT)
  and Caliptra [Adams Bridge](https://github.com/chipsalliance/adams-bridge)
  (Apache-2.0) — architecture references only; **no code copied** (ADR-0001).
- NIST ACVP-Server vectors; Google Wycheproof ML-DSA vectors.

## License

Apache-2.0 (see [LICENSE](LICENSE)). Vendored test vectors: NIST public
domain, Wycheproof Apache-2.0 — provenance in [vectors/README.md](vectors/README.md).