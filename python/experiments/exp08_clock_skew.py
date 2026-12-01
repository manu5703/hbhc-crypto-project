"""Sec. 6.2.8 / Table 7: clock desynchronization.

Part A: verifier clock offset swept -50 s .. +90 s relative to the moment a
heartbeat was generated (dh = 10, Wmax = 30). Paper: accepted for
0 <= offset <= Wmax, rejected otherwise, boundary at age 3 epochs.

Part B (Table 7): verifier lags by eps. Parent revoked right after a heartbeat;
we measure the time until the child is permanently denied (last success +
poll step). With a lagging verifier, 'first failed authentication' is not a
useful measure: the freshest heartbeat looks future-dated to it for the first
eps seconds of every epoch and is rejected as FUTURE, then accepted again.
We also report how many of those FUTURE rejections happen before revocation
(availability cost of lag with zero future tolerance), and repeat with the
future check off (Algorithm 3 exactly as printed). With the check on and
eps >= dh, a lagging verifier rejects every live proof and only accepts them
after revocation, so Table 7 can only have been produced without it.
"""
from __future__ import annotations

from common import save, table
import paper_values as PV

from hbhc import (Agent, AgentKeys, HeartbeatBundle, Network, Params, Reason, SimScheduler,
                  SkewedClock, Verifier, auth_proof, create_credential, heartbeat_for_epoch,
                  verify_auth)
from hbhc.clock import FuncClock


def sweep():
    P = Params(dh=10, w_max=30)
    root = AgentKeys.generate()
    ck = root.derive_child("c")
    cred = create_credential("c", ck.pk, root.hpk, "root", 1)
    ch = b"\x00" * 32
    e = 170_000_000
    pf = auth_proof(ck, cred, HeartbeatBundle(heartbeat_for_epoch(root, e)), ch)
    t_gen = e * P.dh + 0.001
    out = {}
    for off in range(-50, 91, 5):
        r = verify_auth(pf, root.hpk, ch, t_gen + off, P)
        out[off] = "accept" if r.ok else r.reason.value
    return out


def lag_window(eps: float, poll: float = 0.05, dh=10.0, w_max=30.0, reject_future=True):
    p = Params(dh=dh, w_max=w_max, reject_future=reject_future)
    s = SimScheduler()
    net = Network(s)
    v = Verifier(p, SkewedClock(FuncClock(s.now), -eps), track_challenges=False)
    root = Agent.root("root", p, s, net, [v])
    c = root.spawn("c")
    # pre-revocation availability: authenticate every poll for 3 epochs
    future_rejects = attempts = 0
    t = 0.0
    while t < 100.0:
        s.run_until(t)
        r = c.authenticate(v)
        attempts += 1
        future_rejects += (r.reason == Reason.FUTURE)
        t += poll
    s.run_until(100.0)                 # right after the epoch-10 heartbeat
    root.revoke()
    t0 = s.now()
    last_ok = None
    t = t0
    while t - t0 < w_max + dh + eps + 20:
        s.run_until(t)
        if c.authenticate(v).ok:
            last_ok = t - t0
        t += poll
    return last_ok + poll, future_rejects / attempts


def main():
    a = sweep()
    acc = [o for o, r in a.items() if r == "accept"]
    print(f"Part A: accepted offsets {min(acc)}..{max(acc)} s (5 s steps); paper: 0..Wmax(30)")
    print("   ", a)
    rows, b = [], {}
    for eps, (pm, pb, px) in PV.TABLE7_SKEW.items():
        w, frac = lag_window(eps)
        w2, frac2 = lag_window(eps, reject_future=False)
        b[eps] = {"window_s": w, "bound_s": 40 + eps, "pre_revocation_future_reject_frac": frac,
                  "vs_oauth": 3600 / w, "alg3_as_printed_window_s": w2,
                  "alg3_as_printed_reject_frac": frac2}
        rows.append([eps, f"{w:.2f}", f"{frac:.1%}", f"{w2:.2f}", f"{frac2:.1%}", 40 + eps,
                     f"{3600 / w2:.0f}x", f"{pm} / {pb} / {px}"])
    print("\nPart B: Table 7 (dh = 10 s, Wmax = 30 s, verifier lags by eps)")
    table(rows, ["eps s", "Wz (future check on)", "live auths rejected",
                 "Wz (Alg. 3 as printed)", "live auths rejected", "bound s",
                 "vs OAuth 3600 s", "paper Wz / bound / vs OAuth"])
    save("exp08_clock_skew", {"sweep": a, "table7": b})


if __name__ == "__main__":
    main()
