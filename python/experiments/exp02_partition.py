"""Sec. 6.2.2: partition tolerance.

dh = 2 s, max age 3 epochs (Wmax 6 s). The child receives one heartbeat, then
is fully partitioned. We authenticate once per epoch (mid-epoch) and record
which heartbeat ages are accepted. Expected: ages 0-3 accepted, age 4
rejected, i.e. revocation by Wmax + dh = 8 s, with zero network traffic
during verification (the verifier has no network object at all).
"""
from __future__ import annotations

from common import save, table
import paper_values as PV

from hbhc import Agent, Network, Params, SimScheduler, Verifier
from hbhc.clock import FuncClock


def main():
    p = Params(dh=2.0, w_max=6.0)
    s = SimScheduler()
    net = Network(s)
    v = Verifier(p, FuncClock(s.now))
    root = Agent.root("root", p, s, net, [v])
    c = root.spawn("child")
    net.partition("child")
    bytes_before = net.total_bytes()
    rows, ages = [], {}
    for age in range(7):
        s.run_until(age * p.dh + p.dh / 2)
        r = c.authenticate(v)
        ages[age] = r.ok
        rows.append([age, f"{s.now():.1f} s", "accept" if r.ok else f"reject ({r.reason.value})"])
    table(rows, ["heartbeat age (epochs)", "time", "result"])
    delivered_after = sum(ch.stats.delivered for ch in net.channels.values())
    first_reject = min(a for a, ok in ages.items() if not ok)
    out = {"ages": ages, "first_rejected_age": first_reject,
           "revocation_s": (first_reject) * p.dh,
           "heartbeats_delivered_during_partition": delivered_after,
           "paper": PV.PARTITION,
           "match": [a for a, ok in ages.items() if ok] == PV.PARTITION["accept_ages"]
           and first_reject == PV.PARTITION["reject_age"]}
    print(f"first rejected age {first_reject} -> revoked by {(first_reject) * p.dh:g} s; "
          f"matches paper: {out['match']}")
    save("exp02_partition", out)


if __name__ == "__main__":
    main()
