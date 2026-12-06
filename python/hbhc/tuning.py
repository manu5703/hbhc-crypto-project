"""Choosing Delta_h and W_max: closed-form model of the revocation bound,
false-revocation rate and bandwidth (docs/TUNING.md; validated in exp12).

Notation
  dh   heartbeat interval Delta_h (s)       A    max age W_max / Delta_h (epochs)
  N    buffer: heartbeats for epochs e..e+N-1 are sent at every tick (N = 1: none)
  r    independent paths (dual-path: r = 2)  p    loss probability of one send
  eps  verifier clock lag (s)                s    heartbeat size (168 B ECDSA, 40 B hash chain)

Results
  bound      W_z <= (A + N) * dh + eps            (Theorem 1 is the case N = 1)
  denial     an attempt in epoch e is denied iff every copy of every heartbeat
             for epochs e-A..e was lost.
    i.i.d. loss, steady state:  (p^r)^((A+1) * N)
    i.i.d. loss from spawn:     (1/E) sum_e (p^r)^(sum_{e'=max(0,e-A)}^{e} min(e', N-1)+1)
    bursty loss (Gilbert model in continuous time, mean burst T_b seconds):
                                (p * P_BB(dh)^(A+N-1))^r,
                                P_BB(t) = p + (1-p) exp(-t (1/T_b) / (1-p))
  bandwidth  r * N * s / dh  bytes/s per child

Consequences (derived in docs/TUNING.md)
  * Under i.i.d. loss only the product r*(A+1)*N matters for denials, and
    bandwidth * bound = s * r * N * (A+N) / ... : the cheapest way to reach a
    target denial rate f within bound B is r = N = 1, A + 1 = k = ceil(ln f / ln p),
    dh = (B - eps) / k, costing s * k / (B - eps) bytes/s per child.
  * Under bursty loss, time diversity (larger A, or a buffer) decays like
    P_BB^A, which is close to 1 when bursts are long compared with dh, while
    path diversity (r = 2) squares the denial probability. Dual-path beats a
    larger W_max at equal bandwidth and equal bound.
  * A buffer of N extends the revocation bound by (N - 1) * dh: under bursty
    loss it is exactly a larger W_max; under i.i.d. loss it is redundancy.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Iterable, Optional

ECDSA_HB = 168
HASHCHAIN_HB = 40


def zombie_bound(dh: float, max_age: int, eps: float = 0.0, buffer: int = 1) -> float:
    """Worst-case time from revocation to permanent denial."""
    return (max_age + buffer) * dh + eps


def p_bb(p: float, mean_burst: float, t: float) -> float:
    """P(link Bad at time t | Bad at 0) for the continuous-time Gilbert model
    with stationary loss p and mean Bad duration mean_burst (seconds)."""
    if p <= 0:
        return 0.0
    if p >= 1:
        return 1.0
    beta = 1.0 / mean_burst
    lam = beta / (1.0 - p)               # alpha + beta, with alpha = p * beta / (1 - p)
    return p + (1.0 - p) * math.exp(-lam * t)


def deny_steady(p: float, max_age: int, paths: int = 1, buffer: int = 1,
                mean_burst: Optional[float] = None, dh: float = 10.0) -> float:
    """Steady-state probability that an honest attempt is denied."""
    if mean_burst is None:
        return (p ** paths) ** ((max_age + 1) * buffer)
    one = p * p_bb(p, mean_burst, dh) ** (max_age + buffer - 1)
    return one ** paths


def fprr_from_spawn(p: float, max_age: int, epochs: int, paths: int = 1, buffer: int = 1) -> float:
    """Mean denial rate over the first `epochs` epochs after spawn (i.i.d. loss),
    including the cold start: a fresh child has no older heartbeat to fall back on."""
    q = p ** paths
    total = 0.0
    for e in range(epochs):
        copies = sum(min(x, buffer - 1) + 1 for x in range(max(0, e - max_age), e + 1))
        total += q ** copies
    return total / epochs


def bandwidth(dh: float, size: int = ECDSA_HB, paths: int = 1, buffer: int = 1,
              children: int = 1) -> float:
    """Bytes per second sent by one parent."""
    return paths * buffer * size * children / dh


def min_epochs_iid(p: float, target: float) -> int:
    """k = ceil(ln f / ln p): heartbeats that must all be lost for a denial."""
    if p <= 0:
        return 1
    return max(1, math.ceil(math.log(target) / math.log(p) - 1e-12))


@dataclass(frozen=True)
class Config:
    dh: float
    max_age: int
    paths: int
    buffer: int
    bound: float
    deny: float
    bytes_per_s: float

    @property
    def w_max(self) -> float:
        return self.max_age * self.dh


def recommend(loss: float, target_deny: float, max_bound: float, eps: float = 0.0,
              size: int = ECDSA_HB, children: int = 1, mean_burst: Optional[float] = None,
              paths: Iterable[int] = (1, 2), buffers: Iterable[int] = (1,),
              min_dh: float = 0.5, min_max_age: int = 1,
              max_age_limit: int = 60) -> list[Config]:
    """Every configuration meeting the bound and denial target, cheapest first.
    For each (A, r, N) the largest dh that meets the bound is used, since a
    larger dh is cheaper; it is capped below by min_dh (latency, CPU).
    min_max_age = 1 keeps one epoch of slack for delivery latency: with A = 0
    a heartbeat arriving just after the epoch boundary already causes a denial,
    which this zero-latency model does not see."""
    out = []
    for r in paths:
        for n in buffers:
            for a in range(min_max_age, max_age_limit + 1):
                dh = (max_bound - eps) / (a + n)
                if dh < min_dh:
                    break
                d = deny_steady(loss, a, r, n, mean_burst, dh)
                if d <= target_deny * (1 + 1e-9):
                    out.append(Config(dh, a, r, n, zombie_bound(dh, a, eps, n), d,
                                      bandwidth(dh, size, r, n, children)))
    return sorted(out, key=lambda c: (c.bytes_per_s, c.bound))
