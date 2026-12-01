"""Appendix B: gossip-based heartbeat distribution, FPRR vs fan-out.

Static overlay of N = 100 nodes (node 0 = parent). Each node forwards a new
heartbeat to `k` fixed random peers; each hop is lost with probability 10%.
100 epochs; each node authenticates once per epoch with max age 3.
FPRR = denied attempts / all attempts. Paper: 10.84% at k = 3, 0% at k >= 5.
Nodes with no inbound overlay edge never receive anything, so low fan-out
FPRR is driven by overlay connectivity, not by per-hop loss.
"""
from __future__ import annotations

import argparse
import random
import statistics

from common import save, table
import paper_values as PV

from hbhc.transport import build_overlay, gossip_flood


def run(k: int, loss: float, seed: int, n=100, epochs=100, max_age=3) -> tuple[float, int]:
    rng = random.Random(seed)
    overlay = build_overlay(n, k, rng)
    last = {u: None for u in range(1, n)}
    denied = attempts = 0
    for e in range(epochs):
        for u in gossip_flood(overlay, loss, rng):
            if u:
                last[u] = e
        for u in range(1, n):
            attempts += 1
            denied += last[u] is None or e - last[u] > max_age
    unreachable = sum(1 for u in range(1, n) if last[u] is None)
    return 100 * denied / attempts, unreachable


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=50)
    ap.add_argument("--loss", type=float, default=0.10)
    a = ap.parse_args()
    rows, out = [], {}
    for k in [2, 3, 4, 5, 6, 8]:
        rs = [run(k, a.loss, s) for s in range(a.seeds)]
        f = [x[0] for x in rs]
        u = [x[1] for x in rs]
        out[k] = {"mean_pct": statistics.fmean(f), "min_pct": min(f), "max_pct": max(f),
                  "single_run_pct": f[0], "mean_unreachable_nodes": statistics.fmean(u),
                  "runs_with_zero_fprr": sum(x == 0 for x in f)}
        rows.append([k, f"{out[k]['mean_pct']:.2f}%", f"{min(f):.2f}-{max(f):.2f}%",
                     f"{out[k]['mean_unreachable_nodes']:.2f}",
                     f"{out[k]['runs_with_zero_fprr']}/{a.seeds}",
                     f"{PV.GOSSIP_FPRR.get(k, '—')}"])
    print(f"Gossip FPRR, N=100, per-hop loss {a.loss:.0%}, {a.seeds} random overlays per fan-out")
    table(rows, ["fan-out k", "mean FPRR", "range", "unreachable nodes", "overlays with 0%", "paper %"])
    save("exp09_gossip", {"loss": a.loss, "seeds": a.seeds, "fanout": out})


if __name__ == "__main__":
    main()
