"""Heartbeats: Algorithm 1 (HeartbeatGen) and the 168-byte wire format.

    epoch      = floor(t / Delta_h)
    commitment = H(hpk_p || epoch)          epoch as uint64 big-endian
    sigma_h    = Sign(hsk_p, commitment)    (commitment signed as a prehash)
    output (epoch, commitment, sigma_h, hpk_p)

Wire: commitment(32) || sigma_h(64) || epoch(8) || hpk_p(64) = 168 bytes.
"""
from __future__ import annotations

from dataclasses import dataclass

from ecdsa import VerifyingKey

from .clock import epoch_of
from .keys import AgentKeys
from .params import EPOCH_SENTINEL
from .primitives import H, PK_LEN, SIG_LEN, sign_digest, u64, verify_digest

HEARTBEAT_LEN = 32 + SIG_LEN + 8 + PK_LEN  # 168


def commitment_of(hpk: bytes, epoch: int, child_id: str | None = None) -> bytes:
    """Paper: H(hpk || epoch). Fix 2 (per-child): H(hpk || H(child_id) || epoch)."""
    if child_id is None:
        return H(hpk, u64(epoch))
    return H(hpk, H(child_id.encode()), u64(epoch))


@dataclass(frozen=True)
class Heartbeat:
    epoch: int
    commitment: bytes
    sig: bytes
    hpk: bytes

    @property
    def is_sentinel(self) -> bool:
        return self.epoch == EPOCH_SENTINEL

    def encode(self) -> bytes:
        return self.commitment + self.sig + u64(self.epoch) + self.hpk

    @classmethod
    def decode(cls, b: bytes) -> "Heartbeat":
        if len(b) != HEARTBEAT_LEN:
            raise ValueError(f"heartbeat must be {HEARTBEAT_LEN} bytes")
        return cls(
            commitment=b[0:32],
            sig=b[32:96],
            epoch=int.from_bytes(b[96:104], "big"),
            hpk=b[104:168],
        )


def heartbeat_for_epoch(keys: AgentKeys, epoch: int, child_id: str | None = None) -> Heartbeat:
    c = commitment_of(keys.hpk, epoch, child_id)
    return Heartbeat(epoch=epoch, commitment=c, sig=sign_digest(keys.hsk_obj, c), hpk=keys.hpk)


def heartbeat_gen(keys: AgentKeys, t: float, dh: float) -> Heartbeat:
    """Algorithm 1."""
    return heartbeat_for_epoch(keys, epoch_of(t, dh))


def sentinel_heartbeat(keys: AgentKeys, child_id: str | None = None) -> Heartbeat:
    """Explicit revocation: a heartbeat with epoch = 2^64 - 1."""
    return heartbeat_for_epoch(keys, EPOCH_SENTINEL, child_id)


def precompute_heartbeats(keys: AgentKeys, first_epoch: int, count: int) -> list[Heartbeat]:
    """Pre-computation for planned disconnection / delivery buffer."""
    return [heartbeat_for_epoch(keys, e) for e in range(first_epoch, first_epoch + count)]


def verify_heartbeat_sig(hpk_vk: VerifyingKey, hpk: bytes, epoch: int, sig: bytes,
                         child_id: str | None = None) -> bool:
    """Recompute commitment = H(hpk || epoch) and check sigma_h (Alg. 3 line 2)."""
    return verify_digest(hpk_vk, sig, commitment_of(hpk, epoch, child_id))
