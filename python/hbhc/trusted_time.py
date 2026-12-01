"""Fix 4: authenticated time for the verifier.

HBHC's revocation bound holds only if the verifier's clock is right: wind it
back and an expired heartbeat looks fresh again. This module gives the verifier
a clock built from several *signed* time sources, in the spirit of Roughtime
(and RFC 3161 timestamps):

  * the verifier sends a fresh random nonce to each source;
  * each source answers (midpoint, radius) signed over the nonce, so a reply
    cannot be forged, altered or replayed;
  * replies from pinned keys are kept; the clock uses their median and trusts
    it only if a majority of sources answered and agree;
  * between syncs, uncertainty grows with the local oscillator's drift.

The verifier fails closed (Reason.CLOCK_UNTRUSTED) whenever the clock is not
trusted. This is a simplified model: real Roughtime uses Ed25519, Merkle-tree
batching and chained requests; a deployment should use a Roughtime client.
"""
from __future__ import annotations

import math
import secrets
import statistics
from dataclasses import dataclass
from typing import Callable, Optional

from .keys import AgentKeys
from .primitives import load_vk, sign_msg, verify_msg

TAG = b"hbhc-time-v1"


def _us(x: float) -> int:
    return int(round(x * 1e6))


def _i64(x: int) -> bytes:
    return x.to_bytes(8, "big", signed=True)


def _signed_bytes(nonce: bytes, midpoint: float, radius: float) -> bytes:
    return TAG + nonce + _i64(_us(midpoint)) + _i64(_us(radius))


@dataclass(frozen=True)
class TimeResponse:
    midpoint: float
    radius: float
    sig: bytes


class TimeServer:
    """A signed time source. `true_time` is its reference clock; `offset` lets a
    test model a server that lies (it still signs, with its real key)."""

    def __init__(self, name: str, true_time: Callable[[], float], radius: float = 0.01,
                 offset: float = 0.0):
        self.name = name
        self.true_time = true_time
        self.radius = radius
        self.offset = offset
        self._keys = AgentKeys.generate()
        self.pk = self._keys.pk

    def respond(self, nonce: bytes) -> TimeResponse:
        mid = self.true_time() + self.offset
        return TimeResponse(mid, self.radius, sign_msg(self._keys.sk_obj,
                                                       _signed_bytes(nonce, mid, self.radius)))


@dataclass
class TimeSource:
    """What the verifier is configured with: how to ask, and the pinned key."""
    ask: Callable[[bytes], Optional[TimeResponse]]
    pk: bytes


class AuthenticatedClock:
    def __init__(self, sources: list[TimeSource], local: Callable[[], float],
                 drift_ppm: float = 100.0, max_uncertainty: float = 1.0,
                 max_disagreement: float = 1.0):
        self.sources = sources
        self.local = local
        self.drift = drift_ppm * 1e-6
        self.max_uncertainty = max_uncertainty
        self.max_disagreement = max_disagreement
        self._ref: Optional[tuple[float, float, float]] = None  # (mid, radius, local_at_sync)
        self.rejected = 0          # replies dropped (bad signature, wrong nonce, ...)

    def sync(self) -> bool:
        nonce = secrets.token_bytes(32)
        good: list[TimeResponse] = []
        for src in self.sources:
            try:
                r = src.ask(nonce)
            except Exception:
                r = None
            if r is None:
                continue
            if verify_msg(load_vk(src.pk), r.sig, _signed_bytes(nonce, r.midpoint, r.radius)):
                good.append(r)
            else:
                self.rejected += 1
        quorum = len(self.sources) // 2 + 1
        if len(good) < quorum:
            self._ref = None
            return False
        med = statistics.median(r.midpoint for r in good)
        agree = [r for r in good if abs(r.midpoint - med) <= self.max_disagreement]
        if len(agree) < quorum:
            self._ref = None
            return False
        spread = max(r.midpoint for r in agree) - min(r.midpoint for r in agree)
        radius = max(r.radius for r in agree) + spread / 2
        self._ref = (med, radius, self.local())
        return True

    def now(self) -> float:
        if self._ref is None:
            return self.local()
        mid, _, at = self._ref
        return mid + (self.local() - at)

    def uncertainty(self) -> float:
        if self._ref is None:
            return math.inf
        _, radius, at = self._ref
        return radius + self.drift * max(0.0, self.local() - at)

    def trusted(self) -> bool:
        return self.uncertainty() <= self.max_uncertainty
