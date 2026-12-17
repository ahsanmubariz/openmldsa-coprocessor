# OpenMLDSA

Open-source **ML-DSA (FIPS 204) secure co-processor**: synthesizable
Verilog RTL implementing KeyGen, Sign and Verify for ML-DSA-44/-65/-87,
validated entirely in simulation — no FPGA or ASIC hardware targets in v1.

> **Security posture (v1): this is an unprotected reference design.**
> It makes **no side-channel security claim** — no masking, no shuffling,
> no fault sensors, no TVLA. See [docs/security.md](docs/security.md).
> Side-channel hardening is the v2 milestone. Not for production use,
> not on any certification path.

Personal, open-source research project (single maintainer). Apache-2.0.

## Status

All milestones complete as of 2026-12-17; every validation gate green.

| Milestone | State |
|---|---|
| M0 setup + reuse gate | **done** — golden model passes 1020/1020 NIST ACVP + 1138/1138 Wycheproof cases for -44/-65/-87; ADR-0001 chose clean-room rewrite over forking ML-DSA-OSH |
| M1 building blocks | **done** — Keccak, modmul/NTT, samplers, pointwise, pack/unpack implemented against frozen contracts ([docs/block_contracts.md](docs/block_contracts.md)) |
| M2 Verify top-level | **done** — `mldsa_verify_top` FSM + byte-stream interface; ACVP sigVer 135/135, Wycheproof 631/631 |
| M3 KeyGen + Sign | **done** — `mldsa_keygen_top`, `mldsa_sign_top`; ACVP keyGen 75/75, sigGen 270/270 byte-exact |
| M4 validation closeout | **done** — full matrix green incl. negatives; [docs/m4_validation.md](docs/m4_validation.md) signed off, logs archived in `docs/validation_logs/` |
| v2 masking/TRNG (future, unscheduled; no hardware) | planned |

## Validation results

Full matrix, evidence and sign-off: [docs/m4_validation.md](docs/m4_validation.md).

| Gate | Vectors | Result |
|---|---|---|
| Verilator lint (`--lint-only -Wall`, all RTL) | 14 files | clean (exit 0) |
| Golden model vs NIST ACVP (M0 gate) | full set | green |
| ACVP KeyGen (DUT, Icarus) | 75 | 75/75 byte-exact |
| ACVP SigVer, external + internal interfaces | 135 | 135/135 |
| ACVP SigGen full sweep | 270 | 270/270 byte-exact |
| Wycheproof Verify (-44/-65/-87) | 631 | 631/631 |
| Negative / error paths (fault injection, zeroize, malformed lengths, hint canonicality) | — | covered |

The defect taxonomy surfaced by adversarial validation (vacuous negative-test
passes, zero-length stream semantics, register-width truncation, error-latch
timing) is documented commit-by-commit in
[docs/m4_validation.md §3](docs/m4_validation.md).

## Performance (measured, Icarus Verilog, 10 ns clock)

Cycle counts, not silicon figures. Sign averages over the full 270-vector
sweep (n=90 per set); the spread is rejection-sampling retries, so size
secure elements against the **max**, not the average.

| Operation | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| KeyGen (avg) | 78.3k | 126.9k | 193.5k |
| Sign (avg) | 508k | 1,002k | 1,092k |
| Sign (min–max) | 235–1,479k | 349–3,589k | 505–4,016k |
| Verify, external iface | 142.6k | 219.3k | 339.8k |
| Verify, internal (mu injection) | 137.0k | 214.2k | 334.2k |

## Repository layout

```
rtl/core/    keccak, modmul, ntt, sampler_*, pointwise, packunpack (+ zetas.vh ROM)
rtl/mem/     mem_wrap (1R1W, 4 coeff/word; sim flop-array path validated)
rtl/top/     mldsa_keygen_top, mldsa_sign_top, mldsa_verify_top (FSM integration)
model/       mldsa_ref.py golden model (ACVP-validated), vector_gen.py
tb/cocotb/   per-block + top-level testbenches (Icarus; Verilator lint-only, see ADR-0002)
scripts/     run_acvp.py, run_wycheproof.py, gen_zetas_vh.py
vectors/     NIST ACVP + Wycheproof (vendored) + generated block vectors
docs/        architecture, register map, security, ADRs, block contracts,
             m4_validation.md (+ validation_logs/), medium_article.md
```

## Quickstart

```bash
# tooling: verilator (lint), iverilog (sim), python venv with cocotb
export PATH=/path/to/venv/bin:$PATH     # cocotb >= 2.0 on Python 3.11-3.14

make vectors      # regenerate block vectors from the golden model
make lint         # verilator --lint-only -Wall over all RTL
make test         # all cocotb suites (SIM=icarus), incl. DUT tops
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

## Writing

- [docs/medium_article.md](docs/medium_article.md) — narrative walkthrough:
  architecture, the four defect case studies, and the final numbers.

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