#!/usr/bin/env python3
"""Replay NIST ACVP ML-DSA vectors against the golden model (model/mldsa_ref.py).

Vectors come from https://github.com/usnistgov/ACVP-Server
(gen-val/json-files/ML-DSA-{keyGen,sigGen,sigVer,sigGen-tr1}-FIPS204).

Usage:
    python scripts/run_acvp.py [--acvp-dir DIR] [--modes keyGen,sigGen,sigVer,sigGen-tr1]
                               [--limit N] [--filter PARAMSET]

The ACVP dir defaults to $OPENMLODSA_ACVP_DIR or
/tmp/openmldsa-refs/ACVP-Server/gen-val/json-files.

preHash (HashML-DSA) groups are skipped: out of v1 scope.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "model"))
import mldsa_ref as m  # noqa: E402

DEFAULT_DIRS = [
    os.environ.get("OPENMLODSA_ACVP_DIR", ""),
    os.path.join(os.path.dirname(__file__), "..", "vectors", "acvp"),
    "/tmp/openmldsa-refs/ACVP-Server/gen-val/json-files",
]

FOLDER = {
    "keyGen": "ML-DSA-keyGen-FIPS204",
    "sigGen": "ML-DSA-sigGen-FIPS204",
    "sigVer": "ML-DSA-sigVer-FIPS204",
    "sigGen-tr1": "ML-DSA-sigGen-FIPS204-tr1",
}


def hx(s: str) -> bytes:
    return bytes.fromhex(s) if s else b""


def find_dir(arg: str | None) -> str:
    for d in [arg] + DEFAULT_DIRS:
        if d and os.path.isdir(d):
            return d
    raise SystemExit("ACVP vector dir not found; pass --acvp-dir")


def load(mode: str, root: str):
    base = os.path.join(root, FOLDER[mode])
    prompt = json.load(open(os.path.join(base, "prompt.json")))
    expect = json.load(open(os.path.join(base, "expectedResults.json")))
    exp_by_tc = {}
    for tg in expect["testGroups"]:
        for t in tg["tests"]:
            exp_by_tc[(tg["tgId"], t["tcId"])] = t
    return prompt, exp_by_tc


def ps_of(tg) -> int:
    return int(tg["parameterSet"].split("-")[-1])


def run_keygen(prompt, exp, limit, filt, stats):
    for tg in prompt["testGroups"]:
        ps = ps_of(tg)
        if filt and f"ML-DSA-{ps}" != filt:
            continue
        for t in tg["tests"]:
            if limit and stats["n"] >= limit:
                return
            stats["n"] += 1
            xi = hx(t["seed"])
            pk, sk = m.keygen_internal(xi, ps)
            e = exp[(tg["tgId"], t["tcId"])]
            ok = pk.hex().upper() == e["pk"].upper() and sk.hex().upper() == e["sk"].upper()
            if not ok:
                stats["fail"].append(("keyGen", ps, t["tcId"], "pk" if pk.hex().upper() != e["pk"].upper() else "sk"))
            stats["pass"] += ok


def is_ph(tg) -> bool:
    """preHash == 'preHash' means HashML-DSA (out of v1 scope).
    'pure' / '' / None mean plain ML-DSA (in scope)."""
    return tg.get("preHash") == "preHash"


def run_siggen(prompt, exp, limit, filt, stats, tr1=False):
    for tg in prompt["testGroups"]:
        ps = ps_of(tg)
        if filt and f"ML-DSA-{ps}" != filt:
            continue
        if is_ph(tg):
            stats["skip"].append(("sigGen", tg["tgId"], "HashML-DSA"))
            continue
        det = tg.get("deterministic", False)
        iface = tg.get("signatureInterface", "external")
        kf = tg.get("keyFormat")  # tr1 only: 'seed' or 'expanded'
        for t in tg["tests"]:
            if limit and stats["n"] >= limit:
                return
            stats["n"] += 1
            e = exp[(tg["tgId"], t["tcId"])]
            rnd = hx(t["rnd"]) if "rnd" in t else bytes(32)
            if not det and "rnd" not in t:
                stats["fail"].append(("sigGen", ps, t["tcId"], "hedged test without rnd"))
                continue
            try:
                if kf == "seed":
                    sk = m.keygen_internal(hx(t["seed"]), ps)[1]
                else:
                    sk = sk_of(t)
                if iface == "external":
                    ctx = hx(t.get("context", ""))
                    sig = m.sign_internal(sk, m.format_message(hx(t["message"]), ctx), rnd, ps)
                else:  # internal
                    if "mu" in t:
                        # CAVP-style: message representative injected directly
                        sig = m.sign_internal(sk, b"", rnd, ps, mu=hx(t["mu"]))
                    else:
                        # 'message' holds M' for the internal interface
                        sig = m.sign_internal(sk, hx(t["message"]), rnd, ps)
            except Exception as ex:  # noqa: BLE001
                stats["fail"].append(("sigGen", ps, t["tcId"], f"exception {ex}"))
                continue
            ok = sig.hex().upper() == e["signature"].upper()
            if not ok:
                stats["fail"].append(("sigGen", ps, t["tcId"], "signature mismatch"))
            stats["pass"] += ok


def sk_of(t):
    return hx(t["sk"])


def run_sigver(prompt, exp, limit, filt, stats):
    for tg in prompt["testGroups"]:
        ps = ps_of(tg)
        if filt and f"ML-DSA-{ps}" != filt:
            continue
        if is_ph(tg):
            stats["skip"].append(("sigVer", tg["tgId"], "HashML-DSA"))
            continue
        for t in tg["tests"]:
            if limit and stats["n"] >= limit:
                return
            stats["n"] += 1
            e = exp[(tg["tgId"], t["tcId"])]
            ctx = hx(t.get("context", ""))
            try:
                if tg.get("signatureInterface") == "internal" and "mu" in t:
                    # CAVP-style: message representative injected directly
                    got = m.verify_internal(hx(t["pk"]), b"", hx(t["signature"]), ps,
                                            mu=hx(t["mu"]))
                elif tg.get("signatureInterface") == "internal":
                    # 'message' holds M' for the internal interface
                    got = m.verify_internal(hx(t["pk"]), hx(t["message"]), hx(t["signature"]), ps)
                else:
                    got = m.verify_internal(hx(t["pk"]), m.format_message(hx(t["message"]), ctx),
                                            hx(t["signature"]), ps)
            except Exception as ex:  # noqa: BLE001
                got = False
                stats["fail"].append(("sigVer", ps, t["tcId"], f"exception {ex}"))
            ok = bool(got) == bool(e["testPassed"])
            if not ok:
                stats["fail"].append(("sigVer", ps, t["tcId"], f"expected {e['testPassed']} got {got}"))
            stats["pass"] += ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--acvp-dir")
    ap.add_argument("--modes", default="keyGen,sigGen,sigVer,sigGen-tr1")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--filter")
    args = ap.parse_args()
    root = find_dir(args.acvp_dir)
    stats = {"n": 0, "pass": 0, "fail": [], "skip": []}
    t0 = time.time()
    for mode in args.modes.split(","):
        mode = mode.strip()
        if not mode:
            continue
        prompt, exp = load(mode, root)
        if mode == "keyGen":
            run_keygen(prompt, exp, args.limit, args.filter, stats)
        elif mode == "sigGen":
            run_siggen(prompt, exp, args.limit, args.filter, stats)
        elif mode == "sigGen-tr1":
            run_siggen(prompt, exp, args.limit, args.filter, stats, tr1=True)
        elif mode == "sigVer":
            run_sigver(prompt, exp, args.limit, args.filter, stats)
        else:
            raise SystemExit(f"unknown mode {mode}")
    dt = time.time() - t0
    print(f"\nACVP golden-model run: {stats['pass']}/{stats['n']} passed in {dt:.1f}s")
    from collections import Counter
    reasons = Counter((f[0], f[3].split(":")[0][:60]) for f in stats["fail"])
    for (mode, reason), n in reasons.most_common():
        print(f"  {mode}: {n} x {reason}")
    if stats["fail"]:
        print(f"  first 30 failures:")
        for f in stats["fail"][:30]:
            print("   ", f)
        sys.exit(1)


if __name__ == "__main__":
    main()