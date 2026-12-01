"""Schedulers: one interface, two backends.

SimScheduler      -- discrete-event, simulated seconds (fast, deterministic)
AsyncioScheduler  -- real wall-clock time on an asyncio loop
Agents only call now(), call_at() and call_later(), so the same agent code
runs in both.
"""
from __future__ import annotations

import asyncio
import heapq
import itertools
import time
from typing import Any, Callable


class SimScheduler:
    def __init__(self, start: float = 0.0):
        self._t = float(start)
        self._q: list[tuple[float, int, Callable, tuple]] = []
        self._seq = itertools.count()

    def now(self) -> float:
        return self._t

    def call_at(self, t: float, fn: Callable, *args: Any) -> None:
        heapq.heappush(self._q, (max(t, self._t), next(self._seq), fn, args))

    def call_later(self, dt: float, fn: Callable, *args: Any) -> None:
        self.call_at(self._t + dt, fn, *args)

    def run_until(self, t_end: float) -> None:
        while self._q and self._q[0][0] <= t_end:
            t, _, fn, args = heapq.heappop(self._q)
            self._t = t
            fn(*args)
        self._t = max(self._t, t_end)

    def step(self) -> bool:
        if not self._q:
            return False
        t, _, fn, args = heapq.heappop(self._q)
        self._t = t
        fn(*args)
        return True


class AsyncioScheduler:
    """Real time. now() is time.time() so epochs line up with wall-clock epochs."""

    def __init__(self, loop: asyncio.AbstractEventLoop | None = None):
        self.loop = loop or asyncio.get_event_loop()

    def now(self) -> float:
        return time.time()

    def call_at(self, t: float, fn: Callable, *args: Any) -> None:
        self.loop.call_later(max(0.0, t - time.time()), fn, *args)

    def call_later(self, dt: float, fn: Callable, *args: Any) -> None:
        self.loop.call_later(max(0.0, dt), fn, *args)
