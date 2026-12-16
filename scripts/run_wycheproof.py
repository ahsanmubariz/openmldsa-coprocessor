#!/usr/bin/env python3
"""Replay Wycheproof ML-DSA vectors against the golden model.

Vectors: https://github.com/google/wycheproof testvectors_v1/mldsa_*_{verify,sign_seed,sign_noseed}_test.json

Usage:
    python scripts/run_wycheproof.py [--dir DIR] [--limit N]
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "model"))
import mldsa_ref as m  # noqa: E402

DEFAULT_DIR = os.environ.get(
    "OPENMLODSA_WYCHEPROOF_DIR",
    os.path.join(os.path.dirname(__file__), "..", "vectors", "wycheproof"))


def hx(s):
    return bytes.fromhex(s) if s else b""


def ps_of(alg: str) -> int:
    return int(alg.split("-")[-1])


def run_file(path, limit, stats):
    d = json.load(open(path))
    ps = ps_of(d["algorithm"])
    for g in d["testGroups"]:
        for t in g.get("tests", []):
            if limit and stats["n"] >= limit:
                return
            stats["n"] += 1
            tcid = t.get("tcId")
            try:
                if d["schema"].startswith("mldsa_verify"):
                    pk = hx(g["publicKey"])
                    ctx = hx(t.get("ctx", ""))
                    got = m.verify(pk, hx(t["msg"]), hx(t["sig"]), ps, ctx=ctx)
                    want = t["result"] == "valid"
                else:
                    # sign files: group carries privateKey or privateSeed
                    if "privateSeed" in g:
                        sk = m.keygen_internal(hx(g["privateSeed"]), ps)[1]
                    else:
                        sk = hx(g["privateKey"])
                    rnd = hx(t["rnd"]) if "rnd" in t else bytes(32)
                    if "mu" in t:
                        sig = m.sign_internal(sk, b"", rnd, ps, mu=hx(t["mu"]))
                    else:
                        sig = m.sign(sk, hx(t["msg"]), ps, ctx=hx(t.get("ctx", "")), rnd=rnd)
                    if "sig" in t:
                        got = sig == hx(t["sig"])
                    else:
                        pk = hx(g["publicKey"])
                        got = m.verify(pk, hx(t["msg"]), sig, ps, ctx=hx(t.get("ctx", "")))
                    want = t["result"] == "valid"
            except Exception as ex:  # noqa: BLE001
                got, want = False, t.get("result") == "valid"
                stats["err"].append((os.path.basename(path), tcid, str(ex)[:60]))
            ok = bool(got) == want
            if not ok:
                stats["fail"].append((os.path.basename(path), tcid, t.get("comment", ""),
                                     f"want {want} got {got}"))
            stats["pass"] += ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=DEFAULT_DIR)
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()
    files = sorted(glob.glob(os.path.join(args.dir, "mldsa_*_test.json")))
    if not files:
        raise SystemExit(f"no Wycheproof ML-DSA files in {args.dir}")
    stats = {"n": 0, "pass": 0, "fail": [], "err": []}
    for f in files:
        run_file(f, args.limit, stats)
    print(f"\nWycheproof golden-model run: {stats['pass']}/{stats['n']} passed")
    for e in stats["err"][:10]:
        print("  error:", e)
    if stats["fail"]:
        print(f"  FAILURES ({len(stats['fail'])}):")
        for f_ in stats["fail"][:20]:
            print("   ", f_)
        sys.exit(1)


if __name__ == "__main__":
    main()