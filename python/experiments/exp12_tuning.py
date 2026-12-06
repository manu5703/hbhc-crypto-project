"""Experiment 12: validate the tuning model (hbhc/tuning.py, docs/TUNING.md)
against the protocol code, then derive parameter recipes.

  python experiments/exp12_tuning.py [--epochs 1500] [--children 100] [--seeds 3]

Part 1  denial rate under i.i.d. loss: base, dual-path, buffer; from spawn
        (cold start included) and warm (epochs >= A + N).
Part 2  denial rate under bursty (Gilbert) loss, where i.i.d. formulas fail.
Part 3  revocation window with an N-epoch buffer: (A + N) * dh, not (A + 1) * dh.
Part 4  recipes: cheapest (dh, W_max, paths) for a loss rate, a false-denial
        target and a revocation bound, under i.i.d. and bursty loss.
"""
from __future__ import annotations

import argparse
import math
import random

from common import save, table

from hbhc import Agent, Channel, DualPath, Network, Params, SimScheduler, Verifier
from hbhc.clock import FuncClock, epoch_of
from hbhc.transport import BurstyChannel
from hbhc.tuning import deny_steady, fprr_from_spawn, min_epochs_iid, recommend
from hbhc.verifier import freshness


def cluster_ci(per_child: list[tuple[int, int]], z: float = 1.96) -> tuple[float, float]:
    """95% CI of the denial rate, treating each child as an independent cluster.
    A child's attempts in consecutive epochs are correlated (they share the
    heartbeats that were lost), so a plain binomial interval would be too narrow."""
    n = sum(a for a, _ in per_child)
    rate = sum(d for _, d in per_child) / n
    k = len(per_child)
    mean_a = n / k
    # ratio estimator: variance of (d_i - rate * a_i) / mean_a across clusters
    resid = [(d - rate * a) / mean_a for a, d in per_child]
    se = (sum(r * r for r in resid) / (k - 1) / k) ** 0.5
    return (max(0.0, rate - z * se), rate + z * se)


def verdict(model: float, lo: float, hi: float, attempts: int) -> str:
    if model * attempts < 5:
        return "too rare to resolve"
    return "yes" if lo <= model <= hi else "NO"


def simulate(loss: float, max_age: int, paths: int, buffer: int, burst, epochs: int,
             children: int, seed: int, dh: float = 10.0) -> dict:
    p = Params(dh=dh, w_max=max_age * dh)
    s = SimScheduler()
    rng = random.Random(seed)

    def one():
        return BurstyChannel(s, loss, burst, rng=rng) if burst else Channel(s, loss, rng=rng)
    net = Network(s, (lambda a, b: DualPath(one(), one())) if paths == 2 else (lambda a, b: one()))
    v = Verifier(p, FuncClock(s.now), track_challenges=False)
    root = Agent.root("root", p, s, net, [v], buffer_epochs=buffer)
    kids = [root.spawn(f"c{i}") for i in range(children)]
    warm_from = max_age + buffer
    n = d = 0
    warm = [[0, 0] for _ in kids]
    for e in range(epochs):
        t = e * dh + rng.uniform(0.001, dh - 0.001)       # one attempt per child per epoch
        s.run_until(t)
        ne = epoch_of(t, dh)
        for i, k in enumerate(kids):
            b = k.current_bundle(t)
            bad = b is None or freshness(b.epoch, ne, p) is not None
            n += 1
            d += bad
            if e >= warm_from:
                warm[i][0] += 1
                warm[i][1] += bad
    return {"attempts": n, "denied": d, "warm": [tuple(w) for w in warm]}


def simulate_seeds(seeds: int, *args, **kw) -> dict:
    out = {"attempts": 0, "denied": 0, "warm": []}
    for seed in range(seeds):
        x = simulate(*args, seed=seed, **kw)
        out["attempts"] += x["attempts"]
        out["denied"] += x["denied"]
        out["warm"] += x["warm"]
    out["warm_attempts"] = sum(a for a, _ in out["warm"])
    out["warm_denied"] = sum(d for _, d in out["warm"])
    out["warm_ci95"] = cluster_ci(out["warm"])
    del out["warm"]
    return out


def part1(epochs, children, seeds):
    cases = [(0.1, 1, 1, 1), (0.1, 3, 1, 1), (0.2, 3, 1, 1), (0.3, 3, 1, 1), (0.3, 1, 2, 1),
             (0.3, 3, 2, 1), (0.3, 1, 1, 2), (0.5, 1, 1, 4), (0.1, 3, 1, 4)]
    rows, out = [], []
    for loss, a, r, nb in cases:
        x = simulate_seeds(seeds, loss, a, r, nb, None, epochs, children)
        model_all = fprr_from_spawn(loss, a, epochs, r, nb)
        model_warm = deny_steady(loss, a, r, nb)
        lo, hi = x["warm_ci95"]
        ok = verdict(model_warm, lo, hi, x["warm_attempts"])
        rec = dict(loss=loss, max_age=a, paths=r, buffer=nb, **x, model_from_spawn=model_all,
                   model_warm=model_warm, model_in_ci=ok)
        out.append(rec)
        rows.append([f"{loss:.0%}", a, r, nb,
                     f"{100 * x['denied'] / x['attempts']:.4f}%", f"{100 * model_all:.4f}%",
                     f"{100 * x['warm_denied'] / x['warm_attempts']:.4f}%", f"{100 * model_warm:.4f}%",
                     f"[{100 * lo:.4f}, {100 * hi:.4f}]", ok])
        print(f"  iid {loss} A={a} r={r} N={nb} done", flush=True)
    print("\nPart 1: i.i.d. loss, dh = 10 s (denial rate per attempt)")
    table(rows, ["loss", "A", "paths", "buffer", "sim from spawn", "model from spawn",
                 "sim warm", "model warm", "sim warm 95% CI", "model in CI"])
    return out


def part2(epochs, children, seeds):
    rows, out = [], []
    for burst in (5.0, 10.0, 30.0):
        for a, r, nb in ((3, 1, 1), (3, 2, 1), (3, 1, 4), (1, 2, 1)):
            x = simulate_seeds(seeds, 0.1, a, r, nb, burst, epochs, children)
            model = deny_steady(0.1, a, r, nb, burst, 10.0)
            iid = deny_steady(0.1, a, r, nb)
            lo, hi = x["warm_ci95"]
            ok = verdict(model, lo, hi, x["warm_attempts"])
            out.append(dict(loss=0.1, mean_burst_s=burst, max_age=a, paths=r, buffer=nb, **x,
                            model_bursty=model, model_iid=iid, model_in_ci=ok))
            rows.append([f"{burst:g} s", a, r, nb,
                         f"{100 * x['warm_denied'] / x['warm_attempts']:.4f}%",
                         f"{100 * model:.4f}%", f"[{100 * lo:.4f}, {100 * hi:.4f}]",
                         f"{100 * iid:.6f}%", (f"{model / iid:,.0f}x" if model / iid < 1e6 else f"{model / iid:.1e}x"), ok])
            print(f"  bursty T_b={burst} A={a} r={r} N={nb} done", flush=True)
    print("\nPart 2: bursty loss, 10% of the time Bad, dh = 10 s (warm denial rate)")
    table(rows, ["mean burst", "A", "paths", "buffer", "sim", "bursty model", "sim 95% CI",
                 "i.i.d. model", "i.i.d. underestimates by", "model in CI"])
    return out


def part3():
    rows, out = [], []
    dh, a = 2.0, 3
    for nb in (1, 2, 4, 8):
        p = Params(dh=dh, w_max=a * dh)
        s = SimScheduler()
        v = Verifier(p, FuncClock(s.now))
        root = Agent.root("root", p, s, Network(s), [v], buffer_epochs=nb)
        w = root.spawn("w")
        s.run_until(10 * dh + 0.001)                       # just after a tick: worst case
        root.revoke()
        t0 = s.now()
        t = t0
        while w.authenticate(v).ok:
            t = round(t + 0.01, 3)
            s.run_until(t)
        win = t - t0
        theorem1 = (a + 1) * dh
        model = (a + nb) * dh
        out.append({"buffer": nb, "window_s": win, "theorem1_bound_s": theorem1, "model_bound_s": model})
        rows.append([nb, f"{win:.2f}", f"{theorem1:g}", f"{model:g}"])
    print("\nPart 3: revocation window with an N-epoch buffer (dh = 2 s, W_max = 6 s, revoked just after a tick)")
    table(rows, ["buffer N", "measured window (s)", "Theorem 1 bound (s)", "(A + N) * dh (s)"])
    return out


def part4():
    rows, out = [], []
    for loss in (0.01, 0.05, 0.10):
        for target in (1e-4, 1e-6):
            for bound in (10.0, 40.0, 120.0):
                for burst in (None, 10.0):
                    rec = recommend(loss, target, bound, mean_burst=burst, paths=(1, 2), min_dh=0.5)
                    single = [c for c in rec if c.paths == 1]
                    best = rec[0] if rec else None
                    k = min_epochs_iid(loss, target)
                    out.append({"loss": loss, "target": target, "bound_s": bound,
                                "mean_burst_s": burst, "k_iid": k,
                                "best": best.__dict__ if best else None,
                                "best_single_path": single[0].__dict__ if single else None})
                    f = (lambda c: f"dh={c.dh:.2f}s Wmax={c.w_max:.1f}s r={c.paths}: "
                                   f"{c.bytes_per_s:.1f} B/s")
                    rows.append([f"{loss:.0%}", f"{target:g}", f"{bound:g}",
                                 "i.i.d." if burst is None else f"bursts {burst:g} s",
                                 f(best) if best else "infeasible",
                                 f(single[0]) if single else "infeasible"])
    print("\nPart 4: cheapest configuration per child (168 B heartbeats, dh >= 0.5 s)")
    table(rows, ["loss", "target denial", "bound (s)", "loss model", "cheapest", "cheapest single-path"])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=1500)
    ap.add_argument("--children", type=int, default=100)
    ap.add_argument("--seeds", type=int, default=3)
    a = ap.parse_args()
    res = {"epochs": a.epochs, "children": a.children, "seeds": a.seeds,
           "iid": part1(a.epochs, a.children, a.seeds),
           "bursty": part2(a.epochs, a.children, a.seeds),
           "buffer_window": part3(), "recipes": part4()}
    save("exp12_tuning", res)


if __name__ == "__main__":
    main()
