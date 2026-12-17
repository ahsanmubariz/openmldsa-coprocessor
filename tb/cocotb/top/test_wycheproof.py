"""cocotb tests for mldsa_verify_top against Wycheproof ML-DSA verify vectors.

Drives vectors/wycheproof/mldsa_{44,65,87}_verify_test.json through the top
and compares result_valid against result == "valid". Wycheproof invalid
tests carry specific errorCode values; the v1 RTL only has the generic
error contract (BRIEF §6: one generic error code), so this TB compares the
valid/invalid verdict only.

Env knobs:
  LIMIT_TESTS  max tests per parameter set (default 0 = all)

Edge cases:
  - empty/absent sig: the DUT needs a valid+last handshake to leave
    S_SIG_CAP, so one dummy byte is driven; the length check flags
    len_err and result_valid is 0 regardless of the pipeline result.
"""

import json
import os

import cocotb

import test_mldsa_verify_top as T

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
WY_DIR = os.path.join(ROOT, "vectors", "wycheproof")

FILES = (
    ("mldsa_44_verify_test.json", 44),
    ("mldsa_65_verify_test.json", 65),
    ("mldsa_87_verify_test.json", 87),
)


def hx(s):
    return bytes.fromhex(s) if s else b""


@cocotb.test()
async def wycheproof_verify(dut):
    T.Clock(dut.clk, 10, unit="ns").start()
    await T.reset(dut)

    limit = int(os.environ.get("LIMIT_TESTS", "0"))
    n_run = n_pass = 0
    fails = []

    for fname, ps in FILES:
        d = json.load(open(os.path.join(WY_DIR, fname)))
        assert d["algorithm"] == f"ML-DSA-{ps}", d["algorithm"]
        n_set = 0
        for g in d["testGroups"]:
            pk = hx(g["publicKey"])
            # Wycheproof ships 4 malformed-pk groups per file (pklen ±1
            # byte, 1 test each, all expect invalid). The DUT's S_PK
            # flags len_err when the driven length != pklen_r at pk_last,
            # so drive these like any other test — no hard assert.
            for t in g["tests"]:
                if limit and n_set >= limit:
                    break
                msg = hx(t.get("msg", ""))
                ctx = hx(t.get("ctx", ""))
                sig = hx(t.get("sig", ""))
                want = t["result"] == "valid"

                drive_sig = sig if sig else b"\x00"  # handshake + len_err
                if len(ctx) > 255:
                    # Wycheproof "context too long" invalid vectors (tcId=5
                    # per file, 256-byte ctx). FIPS 204 caps len(ctx) at 255
                    # (8-bit length prefix in M'), and the DUT's ctx_len port
                    # is 8 bits wide — an over-long context is structurally
                    # undrivable, i.e. rejected by construction. Drive an
                    # empty ctx (mu will mismatch -> reject) and expect 0.
                    rv, cyc = await T.run_verify(dut, ps, pk, drive_sig,
                                                 b"", msg, None, 0, 0)
                else:
                    rv, cyc = await T.run_verify(dut, ps, pk, drive_sig,
                                                 ctx, msg, None, 0, 0)
                n_run += 1
                n_set += 1
                if bool(rv) == want:
                    n_pass += 1
                else:
                    fails.append((fname, g.get("source", "?"), t["tcId"],
                                  t.get("comment", ""), rv, want))
                    dut._log.error(
                        f"{fname} tcId={t['tcId']} ({t.get('comment','')}): "
                        f"result_valid={rv} want={t['result']}")
        dut._log.info(f"{fname}: {n_set} tests run")

    for f in fails[:20]:
        dut._log.error(f"FAIL {f[0]} tcId={f[2]} {f[3]}: got {f[4]} want {f[5]}")
    dut._log.info(f"Wycheproof verify RTL run: {n_pass}/{n_run} passed")
    assert n_run > 0, "no tests ran"
    assert n_pass == n_run, f"{n_run - n_pass} failures (see above)"