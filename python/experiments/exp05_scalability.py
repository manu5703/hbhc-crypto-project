"""Sec. 6.2.5 / Table 9 / Appendix A: scalability.

For each N: derive N child keys from one parent, create credentials and a
heartbeat, time verification of all N proofs, then confirm all N are denied
after the heartbeat expires (parent revoked, time advanced past the bound).
"""
from __future__ import annotations

import argparse
import os
import time

from common import save, summarize, table
import paper_values as PV

from hbhc import (AgentKeys, HeartbeatBundle, Params, auth_proof, create_credential,
                  heartbeat_gen, verify_auth)
from hbhc.primitives import load_vk


def run(n: int, P: Params) -> dict:
    root = AgentKeys.generate()
    t0 = time.perf_counter()
    kids = [(f"agent-{i}", root.derive_child(f"agent-{i}")) for i in range(n)]
    creds = [create_credential(i, k.pk, root.hpk, "root", 1) for i, k in kids]
    setup_s = time.perf_counter() - t0
    t = 1_700_000_000.0
    hb = heartbeat_gen(root, t, P.dh)
    vk = load_vk(root.hpk)
    proofs = []
    for (_, k), cred in zip(kids, creds):
        c = os.urandom(32)
        proofs.append((auth_proof(k, cred, HeartbeatBundle(hb), c), c))
    lat, ok = [], 0
    wall = time.perf_counter()
    for p, c in proofs:
        s = time.perf_counter()
        ok += verify_auth(p, root.hpk, c, t, P, vk).ok
        lat.append((time.perf_counter() - s) * 1000)
    wall = time.perf_counter() - wall
    t_after = t + P.zombie_bound() + 0.001        # parent revoked at t: no newer heartbeat
    revoked = sum(not verify_auth(p, root.hpk, c, t_after, P, vk).ok for p, c in proofs)
    st = summarize(lat)
    return {"n": n, "setup_s": setup_s, "accepted_before": ok, "latency_ms": st,
            "verif_per_s": n / wall, "revoked": revoked}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", default="10,50,100,500,1000,5000,10000")
    a = ap.parse_args()
    P = Params()
    rows, out = [], []
    for n in [int(x) for x in a.sizes.split(",")]:
        r = run(n, P)
        out.append(r)
        pm, pp, pv = PV.TABLE9_SCALABILITY.get(n, (None, None, None))
        rows.append([n, f"{r['latency_ms']['mean']:.3f}", f"{r['latency_ms']['p99']:.3f}",
                     f"{r['verif_per_s']:.0f}", f"{r['revoked']}/{n}",
                     f"{pm} / {pp} / {pv} (Rust)"])
        print(f"N={n} done ({r['setup_s']:.1f} s setup)", flush=True)
    table(rows, ["N", "mean ms", "P99 ms", "verif/s", "revoked", "paper mean/P99/verif/s"])
    print(f"paper Python per-verification: ~{PV.PYTHON_VERIFY_MS} ms")
    save("exp05_scalability", {"runs": out})


if __name__ == "__main__":
    main()
