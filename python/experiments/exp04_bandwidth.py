"""Sec. 6.2.4 / Table 5: heartbeat bandwidth.

The paper's table is analytic: 168 B x N / dh, with KB = 1024 B. We compute the
same and also measure bytes actually pushed by the simulator over 300 s
(one-level hierarchy, so each push is a bare 168-byte heartbeat).
"""
from __future__ import annotations

from common import save, table
import paper_values as PV

from hbhc import HEARTBEAT_LEN, Agent, Network, Params, SimScheduler, Verifier
from hbhc.clock import FuncClock


def fmt(bps: float) -> str:
    return f"{bps:.0f} B/s" if bps < 1000 else f"{bps / 1024:.3g} KB/s"


def measured(n: int, dh: float, horizon: float = 300.0) -> float:
    p = Params(dh=dh, w_max=3 * dh)
    s = SimScheduler()
    net = Network(s)
    root = Agent.root("root", p, s, net, [])
    for i in range(n):
        root.spawn(f"c{i}", register=False)
    start = net.total_bytes()          # initial pushes at spawn time
    s.run_until(horizon - 1e-9)
    return (net.total_bytes() - start) / horizon


def main():
    rows, out = [], {}
    for n in [10, 50, 100, 500, 1000]:
        row = [n]
        for dh in [2, 10, 30]:
            analytic = HEARTBEAT_LEN * n / dh
            meas = measured(n, dh) if n <= 100 else None
            out[f"{n}@{dh}"] = {"analytic_Bps": analytic, "measured_Bps": meas}
            row.append(f"{fmt(analytic)}" + (f" (meas {fmt(meas)})" if meas else "")
                       + f" | paper {PV.TABLE5_BANDWIDTH[n][dh]}")
        rows.append(row)
    table(rows, ["sub-agents", "dh = 2 s", "dh = 10 s", "dh = 30 s"])
    save("exp04_bandwidth", {"heartbeat_bytes": HEARTBEAT_LEN, "cells": out})


if __name__ == "__main__":
    main()
