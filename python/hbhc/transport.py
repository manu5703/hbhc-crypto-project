"""Heartbeat distribution (paper Sec. 4: push / pull / pre-computation / gossip).

Any channel that delivers the 168-byte message works. Channels here model
independent per-message loss, fixed latency + jitter, and full partitions.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import Any, Callable, Optional


@dataclass
class ChannelStats:
    sent: int = 0
    dropped: int = 0
    delivered: int = 0
    bytes_sent: int = 0


class Channel:
    def __init__(self, sched, drop: float = 0.0, latency: float = 0.0,
                 jitter: float = 0.0, rng: Optional[random.Random] = None):
        self.sched = sched
        self.drop = drop
        self.latency = latency
        self.jitter = jitter
        self.rng = rng or random.Random()
        self.partitioned = False
        self.stats = ChannelStats()

    def deliver(self, fn: Callable[[Any], None], msg: Any, size: int = 168) -> bool:
        self.stats.sent += 1
        self.stats.bytes_sent += size
        if self.partitioned or (self.drop > 0 and self.rng.random() < self.drop):
            self.stats.dropped += 1
            return False
        d = self.latency + (self.rng.uniform(0, self.jitter) if self.jitter else 0.0)
        self.stats.delivered += 1
        if d <= 0:
            fn(msg)
        else:
            self.sched.call_later(d, fn, msg)
        return True


class BurstyChannel(Channel):
    """Gilbert-model loss in continuous time (docs/TUNING.md). The link
    alternates between Good (delivers) and Bad (drops everything) with
    exponential sojourn times. `loss` is the long-run fraction of time spent
    Bad, `mean_burst` the mean Bad duration in seconds. The state is sampled
    exactly at each send time, so copies sent at the same instant share it."""

    def __init__(self, sched, loss: float, mean_burst: float, latency: float = 0.0,
                 jitter: float = 0.0, rng: Optional[random.Random] = None):
        super().__init__(sched, 0.0, latency, jitter, rng)
        self.loss = loss
        self.lam = (1.0 / mean_burst) / (1.0 - loss)   # alpha + beta
        self._t: Optional[float] = None
        self._bad = False

    def bad_at(self, t: float) -> bool:
        if self._t is None:
            self._bad = self.rng.random() < self.loss          # stationary start
        elif t > self._t:
            p_bad = self.loss + (float(self._bad) - self.loss) * math.exp(-self.lam * (t - self._t))
            self._bad = self.rng.random() < p_bad
        self._t = t
        return self._bad

    def deliver(self, fn, msg, size: int = 168) -> bool:
        if not self.partitioned and self.bad_at(self.sched.now()):
            self.stats.sent += 1
            self.stats.bytes_sent += size
            self.stats.dropped += 1
            return False
        return super().deliver(fn, msg, size)


class DualPath:
    """Two independent channels; the receiver de-duplicates (paper Sec. 4, Table 6)."""

    def __init__(self, a: Channel, b: Channel):
        self.a, self.b = a, b

    @property
    def partitioned(self) -> bool:
        return self.a.partitioned and self.b.partitioned

    @partitioned.setter
    def partitioned(self, v: bool) -> None:
        self.a.partitioned = self.b.partitioned = v

    @property
    def stats(self) -> ChannelStats:
        s = ChannelStats()
        for c in (self.a, self.b):
            s.sent += c.stats.sent
            s.dropped += c.stats.dropped
            s.delivered += c.stats.delivered
            s.bytes_sent += c.stats.bytes_sent
        return s

    def deliver(self, fn, msg, size: int = 168) -> bool:
        x = self.a.deliver(fn, msg, size)
        y = self.b.deliver(fn, msg, size)
        return x or y


@dataclass
class Network:
    """Holds one channel per (parent, child) edge, created on demand."""
    sched: Any
    factory: Optional[Callable[[str, str], Any]] = None
    channels: dict = field(default_factory=dict)

    def channel(self, src: str, dst: str):
        key = (src, dst)
        if key not in self.channels:
            self.channels[key] = self.factory(src, dst) if self.factory else Channel(self.sched)
        return self.channels[key]

    def partition(self, dst: Optional[str] = None, on: bool = True) -> None:
        for (s, d), ch in self.channels.items():
            if dst is None or d == dst:
                ch.partitioned = on

    def total_bytes(self) -> int:
        return sum(ch.stats.bytes_sent for ch in self.channels.values())


def build_overlay(n: int, fanout: int, rng: random.Random) -> list[list[int]]:
    """Static gossip overlay (paper: static N = 100): each node picks `fanout`
    distinct random peers it forwards to. Node 0 is the heartbeat source."""
    return [rng.sample([v for v in range(n) if v != u], min(fanout, n - 1)) for u in range(n)]


def gossip_flood(overlay: list[list[int]], loss: float, rng: random.Random) -> set[int]:
    """Spread one heartbeat from node 0. A node forwards on first receipt; each
    hop is lost independently with probability `loss`. Returns receivers."""
    have = {0}
    frontier = [0]
    while frontier:
        nxt = []
        for u in frontier:
            for v in overlay[u]:
                if v in have or rng.random() < loss:
                    continue
                have.add(v)
                nxt.append(v)
        frontier = nxt
    return have
