"""Walkthrough of HBHC on simulated time (runs in about a second).

  python examples/demo.py

Builds root -> coordinator -> 2 workers, shows the three revocation modes and
the state machine, printing a timeline.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from hbhc import Agent, Network, Params, SimScheduler, Verifier
from hbhc.clock import FuncClock


def show(t, who, msg):
    print(f"t={t:6.2f}s  {who:<12} {msg}")


def main():
    p = Params(dh=2.0, w_max=6.0)          # bound = 8 s
    s = SimScheduler()
    net = Network(s)
    v = Verifier(p, FuncClock(s.now))
    root = Agent.root("root", p, s, net, [v])
    coord = root.spawn("coordinator")
    w1, w2 = coord.spawn("worker-1"), coord.spawn("worker-2")
    agents = [coord, w1, w2]
    print(f"Delta_h={p.dh:g}s  Wmax={p.w_max:g}s  bound={p.zombie_bound():g}s  heartbeat=168 B\n")

    s.run_until(3.0)
    for a in agents:
        show(s.now(), a.id, f"auth={a.authenticate(v).ok}  state={a.state().value}")

    print("\n-- selective revocation: coordinator withholds heartbeats from worker-2")
    coord.revoke_child("worker-2")
    for t in (6.0, 9.0, 12.0):
        s.run_until(t)
        show(t, "worker-2", f"auth={w2.authenticate(v).ok}  state={w2.state().value}")
        show(t, "worker-1", f"auth={w1.authenticate(v).ok}  state={w1.state().value}")

    print("\n-- implicit revocation: root stops heartbeating at t=20.0")
    s.run_until(20.0)
    root.revoke()
    last, denied_at, t = {}, {}, 20.0
    while len(denied_at) < 2:
        for a in (coord, w1):
            st = a.state().value
            if last.get(a.id) != st:
                r = a.authenticate(v)
                show(t, a.id, f"state={st}  auth={r.ok}" + ("" if r.ok else f" ({r.reason.value})"))
                last[a.id] = st
                if not r.ok:
                    denied_at[a.id] = t
        t = round(t + 0.01, 2)
        s.run_until(t)
    d = max(denied_at.values())
    print(f"\nboth denied {d - 20.0:.2f}s after revocation (bound {p.zombie_bound():g}s), "
          f"with no network call at the verifier.")


if __name__ == "__main__":
    main()
