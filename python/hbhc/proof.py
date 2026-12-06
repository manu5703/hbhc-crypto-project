"""Algorithm 2 (AuthProof) plus the heartbeat bundle a child holds.

    proof_data = c || epoch || sigma_h
    sigma_c    = Sign(sk_c, proof_data)
    output (cred_c, epoch, sigma_h, sigma_c)

Multi-level hierarchies: the paper states verification costs O(d) signatures
for depth d and that revoking the root denies grandchildren within the same
bound (Sec. 6.2.6, 6.2.11). We therefore let a proof carry, for every
ancestor above the immediate parent, that ancestor-agent's credential and the
heartbeat of *its* parent ("chain links"). Parents forward these with their
own heartbeat. With verify_chain=False the verifier checks only the
immediate parent exactly as Algorithm 3 is printed (D6).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .credential import Credential
from .heartbeat import Heartbeat
from .keys import AgentKeys
from typing import Optional

from .primitives import H, sign_msg, u64


@dataclass(frozen=True)
class ChainLink:
    cred: Credential   # credential of an intermediate agent X
    epoch: int         # epoch of X's parent's heartbeat
    sig: bytes         # sigma_h of X's parent

    def to_json(self) -> dict:
        return {"cred": self.cred.to_json(), "epoch": self.epoch, "sig": self.sig.hex()}

    @classmethod
    def from_json(cls, d: dict) -> "ChainLink":
        return cls(Credential.from_json(d["cred"]), int(d["epoch"]), bytes.fromhex(d["sig"]))


@dataclass(frozen=True)
class HeartbeatBundle:
    """What a parent pushes to a child: its heartbeat + ancestor chain links."""
    hb: Heartbeat
    ancestors: tuple[ChainLink, ...] = ()

    @property
    def epoch(self) -> int:
        return self.hb.epoch

    def wire_size(self) -> int:
        # 168 B for an ECDSA heartbeat, 40 B for a hash-chain heartbeat (Fix 3).
        return len(self.hb.encode()) + sum(8 + len(l.sig) + len(l.cred.encode())
                                           for l in self.ancestors)


def audience_digest(audience: str, channel_binding: bytes = b"") -> bytes:
    """Fix 9: names the verifier the proof is for and, optionally, the channel
    it travels on (e.g. a TLS exporter value, RFC 9266). Length-prefixed so
    the two fields cannot be shifted into each other."""
    a = audience.encode()
    return H(b"hbhc-aud-v1", len(a).to_bytes(4, "big") + a, channel_binding)


def proof_data(challenge: bytes, epoch: int, hb_sig: bytes,
               action: Optional[str] = None, audience: Optional[str] = None,
               channel_binding: bytes = b"") -> bytes:
    """Paper: c || epoch || sigma_h. Fix 6 appends H(action) when an action is
    named; Fix 9 then appends the audience digest when an audience is named."""
    d = challenge + u64(epoch) + hb_sig
    if action is not None:
        d += H(b"hbhc-action-v1", action.encode())
    if audience is not None:
        d += audience_digest(audience, channel_binding)
    return d


@dataclass(frozen=True)
class AuthProof:
    cred: Credential
    epoch: int
    hb_sig: bytes
    child_sig: bytes
    ancestors: tuple[ChainLink, ...] = field(default=())
    action: Optional[str] = None   # Fix 6
    audience: Optional[str] = None # Fix 9: the verifier this proof was made for

    def to_json(self) -> dict:
        d = {
            "cred": self.cred.to_json(),
            "epoch": self.epoch,
            "hb_sig": self.hb_sig.hex(),
            "child_sig": self.child_sig.hex(),
            "ancestors": [l.to_json() for l in self.ancestors],
        }
        if self.action is not None:
            d["action"] = self.action
        if self.audience is not None:
            d["audience"] = self.audience
        return d

    @classmethod
    def from_json(cls, d: dict) -> "AuthProof":
        return cls(
            cred=Credential.from_json(d["cred"]),
            epoch=int(d["epoch"]),
            hb_sig=bytes.fromhex(d["hb_sig"]),
            child_sig=bytes.fromhex(d["child_sig"]),
            ancestors=tuple(ChainLink.from_json(x) for x in d.get("ancestors", [])),
            action=d.get("action"),
            audience=d.get("audience"),
        )


def auth_proof(keys: AgentKeys, cred: Credential, bundle: HeartbeatBundle,
               challenge: bytes, action: Optional[str] = None,
               audience: Optional[str] = None, channel_binding: bytes = b"") -> AuthProof:
    """Algorithm 2 (Table 4 'Proof creation'). Fix 6: optional action.
    Fix 9: optional audience (the verifier the agent is talking to) and
    channel binding."""
    hb = bundle.hb
    sig_c = sign_msg(keys.sk_obj, proof_data(challenge, hb.epoch, hb.sig, action,
                                             audience, channel_binding))
    return AuthProof(cred=cred, epoch=hb.epoch, hb_sig=hb.sig, child_sig=sig_c,
                     ancestors=bundle.ancestors, action=action, audience=audience)
