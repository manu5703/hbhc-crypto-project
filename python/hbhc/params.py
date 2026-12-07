"""Protocol parameters (paper Section 4 / 6.1)."""
from __future__ import annotations

from dataclasses import dataclass

EPOCH_SENTINEL = 2**64 - 1  # explicit-revocation heartbeat epoch (paper Sec. 4)


@dataclass(frozen=True)
class Params:
    """HBHC timing parameters.

    dh     -- heartbeat interval Delta_h, seconds (paper default 10 s)
    w_max  -- maximum heartbeat age W_max, seconds (paper default 30 s)
    grace_epochs -- optional grace period g (bound grows by g*dh); paper default 0
    reject_future -- reject heartbeats from future epochs. Algorithm 3 does not
        show this check, but Sec. 6.2.6/6.2.8 report rejecting future heartbeats,
        so it is on by default (tolerance 0 epochs).
    future_tolerance_epochs -- how many future epochs to accept when reject_future.
    """

    dh: float = 10.0
    w_max: float = 30.0
    grace_epochs: int = 0
    reject_future: bool = True
    future_tolerance_epochs: int = 0

    # --- improvements (all off = the paper's protocol) ---------------------
    signed_creds: bool = False    # Fix 1: parent signs each child's credential
    per_child_hb: bool = False    # Fix 2: heartbeat commitment includes the child id
    replay_memory: bool = False   # Fix 4: sentinel memory + clock-rollback detection
    bind_action: bool = False     # Fix 6: signed scopes + action bound into the proof
    hb_scheme: str = "ecdsa"      # Fix 3: "ecdsa" (paper) or "hashchain"
    chain_len: int = 360          # Fix 3: chain length T in epochs (credential lifetime)
    # --- HBHC-v2 (docs/HBHC_V2.md) -------------------------------------------
    anchored_trust: bool = False  # Fix 8: child hpk inside the signed credential; verifiers
                                  #        trust pinned root keys only, never agent IDs
    bind_audience: bool = False   # Fix 9: proof names the verifier (+ channel binding)
    self_keys: bool = False       # Fix 10: children generate their own keys (no escrow)

    def __post_init__(self):
        if self.hb_scheme not in ("ecdsa", "hashchain"):
            raise ValueError("hb_scheme must be 'ecdsa' or 'hashchain'")
        if self.hb_scheme == "hashchain" and not self.signed_creds:
            # The chain anchor is only trustworthy inside a parent-signed credential.
            raise ValueError("hb_scheme='hashchain' requires signed_creds=True (Fix 1)")
        if self.anchored_trust and not self.signed_creds:
            # The child's heartbeat key is only trustworthy inside a signed credential.
            raise ValueError("anchored_trust=True requires signed_creds=True (Fix 1)")
        if self.chain_len < 1:
            raise ValueError("chain_len must be >= 1")

    @classmethod
    def v2(cls, **kw) -> "Params":
        """HBHC-v2: every switch that the formal model needs for all properties
        (Fixes 1, 2, 4, 6, 8, 9, 10). Pass hb_scheme="hashchain" for Fix 3."""
        on = dict(signed_creds=True, per_child_hb=True, replay_memory=True, bind_action=True,
                  anchored_trust=True, bind_audience=True, self_keys=True)
        on.update(kw)
        return cls(**on)

    @property
    def per_child(self) -> bool:
        """Heartbeats are addressed to one child (Fix 2, and always with hash chains)."""
        return self.per_child_hb or self.hb_scheme == "hashchain"

    @property
    def max_age(self) -> int:
        """W_max / Delta_h in epochs (Algorithm 3 line 1)."""
        return int(round(self.w_max / self.dh)) + self.grace_epochs

    def zombie_bound(self, epsilon: float = 0.0) -> float:
        """Theorem 1: W_z <= W_max + Delta_h + eps (+ g*Delta_h with grace)."""
        return self.w_max + self.dh + epsilon + self.grace_epochs * self.dh


PAPER_DEFAULT = Params(dh=10.0, w_max=30.0)
