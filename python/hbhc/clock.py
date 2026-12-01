"""Clocks. Everything time-dependent takes a Clock so experiments can run on
simulated time and inject verifier skew."""
from __future__ import annotations

import time
from typing import Callable, Protocol


class Clock(Protocol):
    def now(self) -> float: ...


class RealClock:
    """Wall-clock seconds (time.time)."""

    def now(self) -> float:
        return time.time()


class ManualClock:
    """A clock you set by hand (unit tests)."""

    def __init__(self, t: float = 0.0):
        self.t = float(t)

    def now(self) -> float:
        return self.t

    def set(self, t: float) -> None:
        self.t = float(t)

    def advance(self, dt: float) -> None:
        self.t += dt


class FuncClock:
    """Wraps any zero-arg callable returning seconds."""

    def __init__(self, fn: Callable[[], float]):
        self.fn = fn

    def now(self) -> float:
        return self.fn()


class SkewedClock:
    """base clock + offset. offset < 0 means the clock LAGS (paper's worst case)."""

    def __init__(self, base: Clock, offset: float):
        self.base = base
        self.offset = float(offset)

    def now(self) -> float:
        return self.base.now() + self.offset


def epoch_of(t: float, dh: float) -> int:
    """epoch = floor(t / Delta_h)  (Algorithm 1 line 1)."""
    return int(t // dh)
