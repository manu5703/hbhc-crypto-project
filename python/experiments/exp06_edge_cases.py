"""Sec. 6.2.6: edge cases.

 1. Minimum config dh = 1 s. The paper reports 4.68 s against a 5 s bound;
    with max age 3 the bound is 4 s, so we run both Wmax = 3 s and Wmax = 4 s.
 2. 3-level hierarchy: root revoked, grandchild denied (bound 8 s, dh = 2).
 3. 50 children: all denied within the bound.
 4. Freshness: ages 0-3 accepted, 4+ rejected; future heartbeats rejected.
Default runs on simulated time with the revocation right after a heartbeat;
--realtime runs 1-3 on the wall clock like the paper.
"""
from __future__ import annotations

import argparse
import asyncio
import time

from common import save, table
import paper_values as PV

from hbhc import (Agent, AgentKeys, AsyncioScheduler, HeartbeatBundle, Network, Params,
                  RealClock, SimScheduler, Verifier, auth_proof, create_credential,
                  heartbeat_for_epoch, verify_auth)
from hbhc.clock import FuncClock


def sim_world(p):
    s = SimScheduler()
    net = Network(s)
    v = Verifier(p, FuncClock(s.now), track_challenges=False)
    return s, net, v, Agent.root("root", p, s, net, [v])


def sim_denial(p, build, poll=0.01):
    s, net, v, root = sim_world(p)
    targets = build(root)
    s.run_until(5 * p.dh)
    root.revoke()
    t0 = s.now()
    pending = set(range(len(targets)))
    times = {}
    while pending:
        for i in list(pending):
            if not targets[i].authenticate(v).ok:
                times[i] = s.now() - t0
                pending.discard(i)
        s.run_until(s.now() + poll)
    return max(times.values())


async def rt_denial(p, build, poll=0.05):
    sched = AsyncioScheduler(asyncio.get_running_loop())
    net = Network(sched)
    v = Verifier(p, RealClock(), track_challenges=False)
    root = Agent.root("root", p, sched, net, [v])
    targets = build(root)
    now = time.time()
    await asyncio.sleep((int(now // p.dh) + 1) * p.dh - now + 0.001)
    root.revoke()
    t0 = time.time()
    pending, worst = set(range(len(targets))), 0.0
    while pending:
        for i in list(pending):
            if not targets[i].authenticate(v).ok:
                worst = max(worst, time.time() - t0)
                pending.discard(i)
        await asyncio.sleep(poll)
    return worst


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--realtime", action="store_true")
    a = ap.parse_args()
    run = (lambda p, b: asyncio.run(rt_denial(p, b))) if a.realtime else sim_denial

    one = lambda r: [r.spawn("c")]
    out, rows = {}, []
    for wmax in (3.0, 4.0):
        p = Params(dh=1.0, w_max=wmax)
        w = run(p, one)
        out[f"dh1_wmax{wmax:g}"] = {"window_s": w, "bound_s": p.zombie_bound()}
        rows.append([f"dh=1 s, Wmax={wmax:g} s", f"{w:.2f} s", f"{p.zombie_bound():g} s",
                     f"{PV.EDGE_CASES['dh1_window_s'][0]} s / {PV.EDGE_CASES['dh1_window_s'][1]} s"])

    p = Params(dh=2.0, w_max=6.0)
    w = run(p, lambda r: [r.spawn("c").spawn("g")])
    out["three_level"] = {"window_s": w, "bound_s": p.zombie_bound()}
    rows.append(["3-level, grandchild", f"{w:.2f} s", "8 s",
                 f"{PV.EDGE_CASES['three_level_grandchild_s'][0]} s / 8 s"])

    w = run(p, lambda r: [r.spawn(f"c{i}") for i in range(50)])
    out["fifty_children"] = {"all_denied_by_s": w, "bound_s": p.zombie_bound()}
    rows.append(["50 children, last denied", f"{w:.2f} s", "8 s",
                 f"{PV.EDGE_CASES['fifty_children_all_denied_within_s']} s"])
    table(rows, ["case", "ours", "bound", "paper measured / bound"])

    # 4. freshness boundary + future rejection (Algorithm 3 directly)
    P = Params(dh=10, w_max=30)
    root = AgentKeys.generate()
    ck = root.derive_child("c")
    cred = create_credential("c", ck.pk, root.hpk, "root", 1)
    ch = b"\x00" * 32
    pf = auth_proof(ck, cred, HeartbeatBundle(heartbeat_for_epoch(root, 100)), ch)
    ages = {age: verify_auth(pf, root.hpk, ch, (100 + age) * 10 + 5, P).ok for age in range(-2, 7)}
    print("freshness by age (negative = future):", ages)
    out["freshness"] = ages
    save("exp06_edge_cases", {"mode": "realtime" if a.realtime else "sim", **out})


if __name__ == "__main__":
    main()
