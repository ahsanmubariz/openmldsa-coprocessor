# License attribution notes

Project code: Apache-2.0 (see ../LICENSE).

This project is a **clean-room implementation** (ADR-0001). No code was
copied from the reference repositories below; they were consulted as
architecture references and for the M0 reuse-gate evaluation only:

| Repository | License | Why referenced |
|---|---|---|
| [KULeuven-COSIC/ML-DSA-OSH](https://github.com/KULeuven-COSIC/ML-DSA-OSH) | MIT (with Apache-2.0 portions from GMU/CERG per its NOTICE) | FIPS 204 RTL architecture reference; evaluated and rejected as fork base at the M0 gate (no ACVP run; VHDL Keccak) |
| [chipsalliance/adams-bridge](https://github.com/chipsalliance/adams-bridge) | Apache-2.0 | Architecture reference (cycle counts, block split); ML-DSA-87 only; known CPA/SCA attacks — not a security baseline |
| [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) | US Government work (public domain) | Test vectors (vendored under vectors/acvp) |
| [google/wycheproof](https://github.com/google/wycheproof) | Apache-2.0 | Test vectors (vendored under vectors/wycheproof) |

If any file in rtl/, model/, or scripts/ ever incorporates code from a
referenced project, this file must be updated with the specific license and
copyright notice before the change is merged.