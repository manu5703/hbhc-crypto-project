"""Fix 3: hash-chain heartbeats.

At spawn the parent picks a random seed and builds a chain of T values:

    x_T = seed,   x_{i-1} = H("hbhc-chain" || child_id || i || x_i),   anchor = x_0

The anchor goes into the parent-signed credential (Fix 1). At epoch
start + i the parent releases x_i (40 bytes on the wire: epoch + value).
Anyone can check x_i by hashing it i times back to the anchor; nobody can
compute x_{i+1} from x_i without inverting H. To revoke, the parent stops
releasing values. After T epochs the chain is used up, so the credential
expires on its own.
"""
from __future__ import annotations

import math
import secrets
from dataclasses import dataclass

from .primitives import H, u64

TAG = b"hbhc-chain-v1"
WIRE_LEN = 8 + 32   # epoch + chain value


def _step(child_id: str, i: int, x: bytes) -> bytes:
    """One hash step from x_i to x_{i-1}."""
    return H(TAG, child_id.encode(), u64(i), x)


@dataclass(frozen=True)
class ChainHeartbeat:
    """A hash-chain heartbeat: the epoch and the chain value released for it.

    `sig` holds the 32-byte chain value so the rest of the protocol (ChainLink,
    AuthProof.hb_sig, proof_data) can carry it in the slot the ECDSA heartbeat
    signature uses. `hpk` is the parent's heartbeat key; it is known to the
    child already and is not sent, so the wire form is 8 + 32 = 40 bytes."""
    epoch: int
    sig: bytes
    hpk: bytes

    @property
    def is_sentinel(self) -> bool:
        return False

    def encode(self) -> bytes:
        return u64(self.epoch) + self.sig


@dataclass
class HashChain:
    child_id: str
    length: int
    seed: bytes

    def __post_init__(self):
        # Keep a checkpoint every ~sqrt(T) values so value_at() never rebuilds
        # the whole chain.
        self._every = max(1, int(math.isqrt(self.length)))
        self._ckpt: dict[int, bytes] = {}
        x = self.seed
        for i in range(self.length, 0, -1):
            if i % self._every == 0:
                self._ckpt[i] = x
            x = _step(self.child_id, i, x)
        self.anchor = x  # x_0

    @classmethod
    def new(cls, child_id: str, length: int) -> "HashChain":
        return cls(child_id, length, secrets.token_bytes(32))

    def value_at(self, i: int) -> bytes:
        """x_i for 1 <= i <= length."""
        if not 1 <= i <= self.length:
            raise ValueError("chain exhausted")
        j = min((k for k in self._ckpt if k >= i), default=self.length)
        x = self._ckpt.get(j, self.seed)
        for k in range(j, i, -1):
            x = _step(self.child_id, k, x)
        return x


def verify_chain_value(anchor: bytes, child_id: str, i: int, value: bytes,
                       length: int) -> bool:
    """Hash x_i back i times; it must land on the anchor."""
    if not 1 <= i <= length or len(value) != 32:
        return False
    x = value
    for k in range(i, 0, -1):
        x = _step(child_id, k, x)
    return secrets.compare_digest(x, anchor)


def verify_from_cache(prev_value: bytes, prev_i: int, child_id: str, i: int,
                      value: bytes) -> bool:
    """With the last verified (i', x_i') cached, a new x_i needs only i - i' hashes
    (one per epoch in steady state)."""
    if i <= prev_i:
        return False
    x = value
    for k in range(i, prev_i, -1):
        x = _step(child_id, k, x)
    return secrets.compare_digest(x, prev_value)
