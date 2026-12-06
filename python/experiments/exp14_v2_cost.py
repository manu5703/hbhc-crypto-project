"""Experiment 14: what HBHC-v2 (Fixes 8-10) costs, in Python.

  python experiments/exp14_v2_cost.py

  * verifier state: keys a verifier must hold for a tree of 1 + M + M*L agents;
  * full verification latency (challenge -> verify) at depth 1 and 3, caches warm;
  * proof size on the wire (JSON), which grows with v2 by one key per ancestor.

Python timings are for comparing modes on one machine; rust/ has the absolute numbers.
"""
from __future__ import annotations

import json

from common import save, summarize, table, time_op

from hbhc import Agent, Network, Params, SimScheduler, Verifier
from hbhc.clock import FuncClock

BASE = Params(dh=10.0, w_max=30.0)
MODES = {
    "paper": BASE,
    "fixes 1,2,4,6": Params(dh=10.0, w_max=30.0, signed_creds=True, per_child_hb=True,
                            replay_memory=True, bind_action=True),
    "v2": Params.v2(dh=10.0, w_max=30.0),
    "v2 + hash chains": Params.v2(dh=10.0, w_max=30.0, hb_scheme="hashchain", chain_len=360),
}


def tree(params, mids=10, leaves=100):
    s = SimScheduler()
    v = Verifier(params, FuncClock(s.now), verifier_id="v")
    root = Agent.root("root", params, s, Network(s), [v])
    for i in range(mids):
        m = root.spawn(f"m{i}", scope=("read",))
        for j in range(leaves // mids):
            m.spawn(f"m{i}-w{j}", scope=("read",))
    return v


def chain(params, depth):
    s = SimScheduler()
    v = Verifier(params, FuncClock(s.now), verifier_id="v")
    a = Agent.root("root", params, s, Network(s), [v])
    for d in range(depth):
        a = a.spawn(f"a{d}", scope=("read",))
    s.run_until(15.0)
    return v, a


def main():
    rows, out = [], {}
    for name, p in MODES.items():
        keys = tree(p).trusted_key_count()
        cell = {"verifier_keys_for_111_agents": keys}
        for depth in (1, 3):
            v, leaf = chain(p, depth)
            act = "read" if p.bind_action else None

            def once():
                c = v.issue_challenge()
                proof = leaf.make_proof(c, action=act, audience=v.verifier_id)
                assert v.verify(proof, c, act).ok
            ms = summarize(time_op(once, iters=200, warmup=20))
            c = v.issue_challenge()
            size = len(json.dumps(leaf.make_proof(c, action=act, audience=v.verifier_id).to_json()))
            cell[f"depth{depth}"] = {"prove_and_verify_ms": ms, "proof_json_bytes": size}
        out[name] = cell
        rows.append([name, keys,
                     f"{cell['depth1']['prove_and_verify_ms']['mean']:.2f}",
                     f"{cell['depth3']['prove_and_verify_ms']['mean']:.2f}",
                     cell["depth1"]["proof_json_bytes"], cell["depth3"]["proof_json_bytes"]])
        print(f"  {name} done", flush=True)
    print("\nVerifier state and cost (Python, 200 iterations, caches warm)")
    table(rows, ["mode", "keys held (111 agents)", "depth 1 ms", "depth 3 ms",
                 "proof B depth 1", "proof B depth 3"])
    save("exp14_v2_cost", {"modes": out})


if __name__ == "__main__":
    main()
