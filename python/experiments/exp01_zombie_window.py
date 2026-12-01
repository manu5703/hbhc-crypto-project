"""Sec. 6.2.1 / Table 3: revocation latency (zombie window).

Zombie window = time from parent revocation to the first failed authentication
at the verifier (paper's definition).

Part A (real time, as in the paper): one parent, one child polling every
`--poll` seconds; the parent is revoked right after it emits a heartbeat
(worst case), for dh = 2 s (Wmax 6 s) and dh = 10 s (Wmax 30 s).
Part B (simulated): many trials with the revocation at a uniformly random
phase inside the epoch, to show the full distribution (Wmax, Wmax + dh].

  python experiments/exp01_zombie_window.py            # A + B
  python experiments/exp01_zombie_window.py --sim-only
"""
from __future__ import annotations

import argparse
import asyncio
import random
import time

from common import save, summarize, table
import paper_values as PV

from hbhc import Agent, AsyncioScheduler, Network, Params, RealClock, SimScheduler, Verifier
from hbhc.clock import FuncClock


async def realtime_trial(dh: float, w_max: float, poll: float, revoke_delay: float = 0.0) -> float:
    p = Params(dh=dh, w_max=w_max)
    sched = AsyncioScheduler(asyncio.get_running_loop())
    net = Network(sched)
    v = Verifier(p, RealClock())
    root = Agent.root("orchestrator", p, sched, net, [v])
    child = root.spawn("worker")
    # wait for the next epoch boundary so the revocation lands right after a heartbeat
    now = time.time()
    nxt = (int(now // dh) + 1) * dh
    await asyncio.sleep(nxt - now + 0.001 + revoke_delay)
    assert child.authenticate(v).ok
    root.revoke()
    t_rev = time.time()
    while True:
        r = child.authenticate(v)
        if not r.ok:
            return time.time() - t_rev
        await asyncio.sleep(poll)


def sim_trials(dh: float, w_max: float, trials: int, poll: float, seed: int) -> list[float]:
    rng = random.Random(seed)
    out = []
    for _ in range(trials):
        p = Params(dh=dh, w_max=w_max)
        s = SimScheduler()
        net = Network(s)
        v = Verifier(p, FuncClock(s.now), track_challenges=False)
        root = Agent.root("o", p, s, net, [v])
        c = root.spawn("w")
        s.run_until(5 * dh + rng.uniform(0, dh))
        root.revoke()
        t0 = s.now()
        # Verification outcomes can only change when the verifier's epoch
        # changes, so polling just after each epoch boundary finds the first
        # failure exactly (to `poll`), without stepping through every poll tick.
        b = (int((t0 + w_max - dh) // dh) + 1) * dh
        while True:
            s.run_until(b + poll)
            if not c.authenticate(v).ok:
                break
            b += dh
        out.append(s.now() - t0)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sim-only", action="store_true")
    ap.add_argument("--trials", type=int, default=300)
    ap.add_argument("--poll", type=float, default=0.05)
    a = ap.parse_args()

    res = {"definition": "revocation -> first failed authentication", "poll_s": a.poll}
    rows = []
    for dh, w in [(2.0, 6.0), (10.0, 30.0)]:
        entry = {"dh": dh, "w_max": w, "bound": w + dh}
        if not a.sim_only:
            m = asyncio.run(realtime_trial(dh, w, a.poll))
            entry["realtime_worst_case_s"] = m
        sims = sim_trials(dh, w, a.trials, 0.001, seed=int(dh))
        entry["sim_random_phase"] = summarize(sims)
        res[f"dh{int(dh)}"] = entry
        pm, pb = PV.ZOMBIE_WINDOW[int(dh)]
        rows.append([f"{dh:g} s", f"{w:g} s", f"{w + dh:g} s",
                     f"{entry.get('realtime_worst_case_s', float('nan')):.2f} s",
                     f"{entry['sim_random_phase']['min']:.2f}-{entry['sim_random_phase']['max']:.2f} s "
                     f"(mean {entry['sim_random_phase']['mean']:.2f})",
                     f"{pm} s / {pb} s"])
    print("\nZombie window")
    res["table"] = table(rows, ["dh", "Wmax", "bound", "ours: real-time worst case",
                                f"ours: sim random phase (n={a.trials})", "paper measured / bound"])
    print("\nTable 3 (nominal lifetimes for other mechanisms, from the paper):")
    table([list(r) for r in PV.TABLE3_REVOCATION], ["mechanism", "connected", "partitioned"])
    save("exp01_zombie_window", res)


if __name__ == "__main__":
    main()
