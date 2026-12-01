"""Sec. 6.2.7 / Table 6: false-positive revocation rate under heartbeat loss.

100 children, 100 epochs, dh = 10 s, Wmax = 30 s (max age 3). Each heartbeat
push is lost independently (Bernoulli) with probability `drop`. Every child
authenticates once per epoch at a uniformly random point inside the epoch.
FPRR = denied legitimate attempts / all attempts (parent never revoked).

Modes: base push; '3-epoch buffer' (each push also carries pre-generated
heartbeats for the next 3 epochs); dual-path (two independent lossy paths).
Denials can only come from freshness for honest children, so attempts are
judged with the verifier's freshness rule on the child's best heartbeat
(signatures are valid by construction). --full-crypto runs real Verifier.verify.

Analytic expectation for the base mode. An attempt in epoch e (counting from
the children's spawn at epoch 0) is denied iff every heartbeat for epochs
max(0, e-A)..e was lost, A = max age. So
    FPRR = (1/E) * sum_{e=0}^{E-1} drop^(min(e, A) + 1)
In steady state that is drop^(A+1) (1e-4 at 10%), but the first A epochs,
when the child has no older heartbeat to fall back on, contribute about
drop/E. With E = 100 that cold-start term dominates; it is what the paper's
Table 6 numbers look like (see docs/RESULTS.md).
"""
from __future__ import annotations

import argparse
import random
import statistics

from common import save, table
import paper_values as PV

from hbhc import Agent, Channel, DualPath, Network, Params, SimScheduler, Verifier
from hbhc.clock import FuncClock, epoch_of
from hbhc.verifier import freshness


def run(drop: float, mode: str, seed: int, children=100, epochs=100, w_max=30.0,
        full_crypto=False) -> dict:
    p = Params(dh=10.0, w_max=w_max)
    s = SimScheduler()
    rng = random.Random(seed)
    if mode == "dual":
        factory = lambda a, b: DualPath(Channel(s, drop, rng=rng), Channel(s, drop, rng=rng))
    else:
        factory = lambda a, b: Channel(s, drop, rng=rng)
    net = Network(s, factory)
    v = Verifier(p, FuncClock(s.now), track_challenges=False)
    buf = 4 if mode == "buffer" else 1
    root = Agent.root("root", p, s, net, [v], buffer_epochs=buf)
    # warm start: children spawned at t=0 receive epoch-0 heartbeat(s) over the lossy channel
    kids = [root.spawn(f"c{i}") for i in range(children)]
    attempts = denied = 0
    for e in range(epochs):
        times = sorted((e * p.dh + rng.uniform(0.001, p.dh - 0.001), i) for i in range(children))
        for t, i in times:
            s.run_until(t)
            attempts += 1
            if full_crypto:
                ok = kids[i].authenticate(v).ok
            else:
                b = kids[i].current_bundle(t)
                ok = b is not None and freshness(b.epoch, epoch_of(t, p.dh), p) is None
            denied += not ok
    return {"attempts": attempts, "denied": denied, "fprr_pct": 100.0 * denied / attempts}


def analytic(drop: float, max_age: int, epochs: int) -> float:
    return 100 * sum(drop ** (min(e, max_age) + 1) for e in range(epochs)) / epochs


def max_consecutive_drops(drop: float, seed: int, children=100, epochs=100) -> int:
    rng = random.Random(seed)
    best = 0
    for _ in range(children):
        run_ = 0
        for _ in range(epochs):
            run_ = run_ + 1 if rng.random() < drop else 0
            best = max(best, run_)
    return best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=20, help="independent repetitions")
    ap.add_argument("--full-crypto", action="store_true")
    a = ap.parse_args()
    drops = [0.0, 0.01, 0.05, 0.10, 0.20, 0.30]
    out, rows = {}, []
    for d in drops:
        cell = {}
        for mode in ("base", "buffer", "dual"):
            vals = [run(d, mode, seed, full_crypto=a.full_crypto)["fprr_pct"] for seed in range(a.seeds)]
            cell[mode] = {"single_run_pct": vals[0], "mean_pct": statistics.fmean(vals),
                          "max_pct": max(vals), "runs": vals}
        cell["max_consecutive_drops"] = max_consecutive_drops(d, 0)
        cell["analytic_base_pct"] = analytic(d, 3, 100)
        cell["steady_state_pct"] = 100 * d ** 4
        out[str(d)] = cell
        pb, pbuf, pdual, pmax = PV.TABLE6_FPRR[d]
        f = lambda x: "—" if x is None else f"{x:.2f}%"
        rows.append([f"{d:.0%}",
                     f"{cell['base']['mean_pct']:.3f}% ({f(pb)})",
                     f"{cell['buffer']['mean_pct']:.3f}% ({f(pbuf)})",
                     f"{cell['dual']['mean_pct']:.3f}% ({f(pdual)})",
                     f"{cell['max_consecutive_drops']} ({pmax})",
                     f"{cell['analytic_base_pct']:.4f}%"])
        print(f"drop {d:.0%} done", flush=True)
    print(f"\nTable 6: ours = mean of {a.seeds} runs of 100 children x 100 epochs; (paper value)")
    table(rows, ["drop", "base", "3-epoch buffer", "dual-path", "max consec. drops", "analytic (cold start incl.)"])

    w10 = [run(0.10, "base", seed, w_max=10.0)["fprr_pct"] for seed in range(a.seeds)]
    out["wmax10_at_10pct"] = {"mean_pct": statistics.fmean(w10), "paper_pct": PV.FPRR_WMAX10_AT_10PCT,
                              "analytic_pct": analytic(0.1, 1, 100)}
    print(f"Wmax=10 s at 10% loss: ours {statistics.fmean(w10):.2f}% (paper {PV.FPRR_WMAX10_AT_10PCT}%, "
          f"analytic {analytic(0.1, 1, 100):.2f}%)")
    save("exp07_fprr", {"seeds": a.seeds, "cells": out})


if __name__ == "__main__":
    main()
