"""Sec. 6.2.3 / Table 4: cryptographic latency, 100 iterations per operation.

Operation definitions (chosen to match the paper's sums):
  key generation        AgentKeys.generate(): identity + heartbeat key + cdk
  child derivation      parent.derive_child(id) (2 scalar mults: pk_c, hpk_c)
  heartbeat generation  Algorithm 1
  heartbeat verification  recompute commitment + ECDSA verify (cached hpk)
  credential creation   build credential incl. hb_binding hash
  proof creation        Algorithm 2
  full verification     Algorithm 3 (2 ECDSA verifies + binding hash)
  auth flow total       heartbeat gen + proof creation + full verification
The paper's auth flow total equals the sum of those three rows
(0.052 + 0.050 + 0.156 ~ 0.261 ms Rust; 0.70 + 0.71 + 5.41 = 6.82 ms Python).
"""
from __future__ import annotations

import argparse
import itertools
import os

from common import save, summarize, table, time_op
import paper_values as PV

from hbhc import (AgentKeys, HeartbeatBundle, Params, auth_proof, create_credential,
                  heartbeat_gen, verify_auth)
from hbhc.heartbeat import verify_heartbeat_sig
from hbhc.primitives import load_vk


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iters", type=int, default=100)
    ap.add_argument("--warmup", type=int, default=10)
    a = ap.parse_args()

    P = Params()
    root = AgentKeys.generate()
    child = root.derive_child("c")
    cred = create_credential("c", child.pk, root.hpk, "root", 1)
    hpk_vk = load_vk(root.hpk)
    t = 1_700_000_000.0
    hb = heartbeat_gen(root, t, P.dh)
    ch = os.urandom(32)
    proof = auth_proof(child, cred, HeartbeatBundle(hb), ch)
    ids = (f"c{i}" for i in itertools.count())

    def auth_flow():
        h = heartbeat_gen(root, t, P.dh)
        c = os.urandom(32)
        pr = auth_proof(child, cred, HeartbeatBundle(h), c)
        assert verify_auth(pr, root.hpk, c, t, P, hpk_vk).ok

    ops = {
        "key_generation": AgentKeys.generate,
        "child_derivation": lambda: root.derive_child(next(ids)),
        "heartbeat_generation": lambda: heartbeat_gen(root, t, P.dh),
        "heartbeat_verification": lambda: verify_heartbeat_sig(hpk_vk, root.hpk, hb.epoch, hb.sig),
        "credential_creation": lambda: create_credential("c", child.pk, root.hpk, "root", 1),
        "proof_creation": lambda: auth_proof(child, cred, HeartbeatBundle(hb), ch),
        "full_verification": lambda: verify_auth(proof, root.hpk, ch, t, P, hpk_vk),
        "auth_flow_total": auth_flow,
    }
    assert verify_auth(proof, root.hpk, ch, t, P, hpk_vk).ok

    res, rows = {}, []
    for name, fn in ops.items():
        st = summarize(time_op(fn, a.iters, a.warmup))
        res[name] = st
        rm, rp, pym = PV.TABLE4_LATENCY_MS[name]
        rows.append([name, f"{st['mean']:.4f}", f"{st['p99']:.4f}", f"{pym}",
                     f"{st['mean'] / pym:.2f}x", f"{rm} / {rp}"])
    s3 = res["heartbeat_generation"]["mean"] + res["proof_creation"]["mean"] + res["full_verification"]["mean"]
    print(f"\nTable 4, python-ecdsa, {a.iters} iterations (+{a.warmup} warmup)")
    table(rows, ["operation", "ours mean ms", "ours P99 ms", "paper Python mean ms",
                 "ours / paper", "paper Rust mean / P99 ms"])
    print(f"\nsanity: hb gen + proof + full verify = {s3:.3f} ms vs auth flow "
          f"{res['auth_flow_total']['mean']:.3f} ms; full verify / hb verify = "
          f"{res['full_verification']['mean'] / res['heartbeat_verification']['mean']:.2f} (paper Python 2.09)")
    save("exp03_latency", {"iters": a.iters, "warmup": a.warmup, "ops": res, "sum_check_ms": s3})


if __name__ == "__main__":
    main()
