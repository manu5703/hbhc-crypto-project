"""Optional monotonic sequence-number variant (paper Sec. 4 / 6.3, Experiment 20).

For clock-drift or air-gapped deployments. The parent includes a monotonic
sequence number s instead of a time epoch:
    commitment = H(hpk_p || s)      (s as uint64, same layout as an epoch)
The verifier stores s_last and accepts only if s > s_last and s - s_last <= k.
The paper states that with in-order delivery W_z <= k * Delta_h.

The paper does not say whether s_last is kept per parent or per child.
Keeping it per parent would make siblings that hold the same heartbeat reject
each other, so we keep it per (parent, child) (D9). Because s must strictly
increase, each heartbeat authorises at most one request per verifier.
"""
from __future__ import annotations

from typing import Optional

from .credential import hb_binding
from .heartbeat import Heartbeat, heartbeat_for_epoch, verify_heartbeat_sig
from .keys import AgentKeys
from .primitives import load_vk, verify_msg
from .proof import AuthProof, proof_data
from .verifier import Reason, VerifyResult, OK


class SeqParent:
    def __init__(self, keys: AgentKeys):
        self.keys = keys
        self.s = 0

    def next_heartbeat(self) -> Heartbeat:
        self.s += 1
        return heartbeat_for_epoch(self.keys, self.s)


class SeqVerifier:
    def __init__(self, k: int):
        self.k = k
        self._keys: dict[str, tuple[bytes, object]] = {}
        self._s_last: dict[tuple[str, str], int] = {}

    def register_key(self, agent_id: str, hpk: bytes) -> None:
        self._keys[agent_id] = (hpk, load_vk(hpk))

    def verify(self, proof: AuthProof, challenge: bytes) -> VerifyResult:
        entry = self._keys.get(proof.cred.parent_id or "")
        if entry is None:
            return VerifyResult(False, Reason.NO_CACHED_KEY)
        key = (proof.cred.parent_id or "", proof.cred.id)
        s, s_last = proof.epoch, self._s_last.get(key, 0)
        if not (s > s_last and s - s_last <= self.k):
            return VerifyResult(False, Reason.STALE)
        hpk, vk = entry
        if not verify_heartbeat_sig(vk, hpk, s, proof.hb_sig):
            return VerifyResult(False, Reason.BAD_HEARTBEAT_SIG)
        if proof.cred.hb_binding != hb_binding(hpk, proof.cred.id):
            return VerifyResult(False, Reason.BAD_BINDING)
        if not verify_msg(load_vk(proof.cred.pk), proof.child_sig,
                          proof_data(challenge, s, proof.hb_sig)):
            return VerifyResult(False, Reason.BAD_CHILD_SIG)
        self._s_last[key] = s
        return OK

    def observe(self, parent_id: str, child_id: str, s: int) -> None:
        """Let the verifier learn the latest sequence number out of band."""
        self._s_last[(parent_id, child_id)] = max(self._s_last.get((parent_id, child_id), 0), s)
