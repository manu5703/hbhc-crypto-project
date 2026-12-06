"""Algorithm 3 (VerifyAuth).

Inputs: proof, cached parent heartbeat key hpk_p, the issued challenge c, and
local time t. Steps, in the paper's order:
  1. reject if floor(t/Dh) - epoch > W_max/Dh                     (freshness)
  2. recompute commitment = H(hpk_p || epoch); verify sigma_h       (heartbeat)
  3. reject if cred.hb_binding != H(hpk_p || cred.id)              (binding)
  4. rebuild proof_data = c || epoch || sigma_h; verify sigma_c    (child)
No network access is used anywhere in this module (Theorem 2).
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from ecdsa import VerifyingKey

from .clock import Clock, epoch_of
from .credential import Credential, hb_binding, verify_cred_sig
from .hashchain import verify_chain_value, verify_from_cache
from .heartbeat import verify_heartbeat_sig
from .params import EPOCH_SENTINEL, Params
from .primitives import H, load_vk, verify_msg
from .proof import AuthProof, proof_data


class Reason(str, Enum):
    OK = "ok"
    STALE = "stale_heartbeat"
    FUTURE = "future_heartbeat"
    SENTINEL = "revocation_sentinel"
    NO_CACHED_KEY = "no_cached_parent_key"      # Corollary 1: fail closed
    BAD_HEARTBEAT_SIG = "bad_heartbeat_signature"
    BAD_BINDING = "bad_binding"
    BAD_CHILD_SIG = "bad_child_signature"
    UNKNOWN_CHALLENGE = "unknown_or_used_challenge"
    BROKEN_CHAIN = "broken_ancestor_chain"
    MALFORMED = "malformed_proof"
    NO_HEARTBEAT = "prover_has_no_heartbeat"   # prover side: nothing to present
    # Improvements
    BAD_CRED_SIG = "bad_credential_signature"   # Fix 1
    CRED_EXPIRED = "credential_expired"         # Fix 1
    CLOCK_ROLLBACK = "clock_rollback"           # Fix 4
    OUT_OF_SCOPE = "action_out_of_scope"        # Fix 6
    SCOPE_ESCALATION = "scope_escalation"       # Fix 6
    BAD_CHAIN_VALUE = "bad_chain_value"         # Fix 3
    CHAIN_EXHAUSTED = "chain_exhausted"         # Fix 3: credential lifetime over
    CLOCK_UNTRUSTED = "clock_untrusted"         # Fix 4: no trusted time available
    UNTRUSTED_ROOT = "untrusted_root"           # Fix 8: chain does not end at a pinned root
    WRONG_AUDIENCE = "wrong_audience"           # Fix 9: proof made for another verifier


class TrustConflict(ValueError):
    """Fix 8: an attempt to re-pin a root ID to a different key."""


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    reason: Reason
    level: int = 0  # 0 = immediate parent link, k = k-th ancestor link

    def __bool__(self) -> bool:
        return self.ok


OK = VerifyResult(True, Reason.OK)


def freshness(epoch: int, now_epoch: int, params: Params) -> Optional[Reason]:
    """Algorithm 3 line 1, plus the future-epoch rejection reported in Sec. 6.2.6."""
    if epoch == EPOCH_SENTINEL:
        return Reason.SENTINEL
    if now_epoch - epoch > params.max_age:
        return Reason.STALE
    if params.reject_future and epoch - now_epoch > params.future_tolerance_epochs:
        return Reason.FUTURE
    return None


def verify_auth(proof: AuthProof, hpk_p: bytes, challenge: bytes, t: float,
                params: Params, hpk_vk: Optional[VerifyingKey] = None) -> VerifyResult:
    """Algorithm 3 exactly as printed: single parent, no chain, no challenge store.
    This is the operation timed as 'Full verification' in Table 4."""
    r = freshness(proof.epoch, epoch_of(t, params.dh), params)
    if r:
        return VerifyResult(False, r)
    vk = hpk_vk or load_vk(hpk_p)
    if not verify_heartbeat_sig(vk, hpk_p, proof.epoch, proof.hb_sig):
        return VerifyResult(False, Reason.BAD_HEARTBEAT_SIG)
    if proof.cred.hb_binding != hb_binding(hpk_p, proof.cred.id):
        return VerifyResult(False, Reason.BAD_BINDING)
    try:
        child_vk = load_vk(proof.cred.pk)
    except Exception:
        return VerifyResult(False, Reason.MALFORMED)
    if not verify_msg(child_vk, proof.child_sig, proof_data(challenge, proof.epoch, proof.hb_sig)):
        return VerifyResult(False, Reason.BAD_CHILD_SIG)
    return OK


class Verifier:
    """A resource server / verifier with a local trust cache of heartbeat keys.

    register_key() is the 'initial trust-establishment phase' (Corollary 1):
    the verifier caches hpk for every agent that may act as a parent, and marks
    root(s). How the key is authenticated is out of scope in the paper.
    """

    def __init__(self, params: Params, clock: Clock, verify_chain: bool = True,
                 track_challenges: bool = True, challenge_ttl: float = 60.0,
                 verifier_id: Optional[str] = None):
        self.params = params
        # Fix 9: the name agents put in the proof's audience (e.g. the service's URL).
        self.verifier_id = verifier_id or f"verifier-{secrets.token_hex(4)}"
        self.clock = clock
        self.verify_chain = verify_chain
        self.track_challenges = track_challenges
        self.challenge_ttl = challenge_ttl
        self._keys: dict[str, tuple[bytes, VerifyingKey]] = {}
        self._roots: set[str] = set()
        self._challenges: dict[bytes, float] = {}
        self._revoked_parents: set[str] = set()   # Fix 4: sentinels seen
        self._revoked_keys: set[bytes] = set()    # Fix 4 + 8: sentinels, by heartbeat key
        self._max_epoch_seen: int = -1            # Fix 4: clock high-water mark
        self._chain_cache: dict[bytes, tuple[int, bytes]] = {}  # Fix 3: anchor -> (i, x_i)
        self._cred_ok: set[tuple[bytes, bytes]] = set()          # Fix 1: verified credentials

    # --- trust establishment -------------------------------------------------
    def register_key(self, agent_id: str, hpk: bytes, root: bool = False,
                     vk=None) -> None:
        """Cache an agent's heartbeat key. `vk` overrides the default ECDSA key,
        e.g. a Schnorr key for a threshold root (Fix 5).

        Fix 8 (anchored trust): only roots are registered, and a root ID, once
        pinned, can never be bound to another key. Registering a non-root is
        ignored: intermediate keys come from parent-signed credentials, so a
        compromised agent has nothing to overwrite."""
        if self.params.anchored_trust:
            if not root:
                return
            old = self._keys.get(agent_id)
            if old is not None and old[0] != hpk:
                raise TrustConflict(f"root {agent_id!r} is already pinned to another key")
        self._keys[agent_id] = (hpk, vk if vk is not None else load_vk(hpk))
        self._cred_ok.clear()
        if root:
            self._roots.add(agent_id)

    def trusted_key_count(self) -> int:
        """How many keys this verifier must hold (O(N) in paper mode, #roots with Fix 8)."""
        return len(self._keys)

    def forget_key(self, agent_id: str) -> None:
        self._keys.pop(agent_id, None)
        self._roots.discard(agent_id)

    def has_key(self, agent_id: str) -> bool:
        return agent_id in self._keys

    # --- challenges ----------------------------------------------------------
    def issue_challenge(self) -> bytes:
        c = secrets.token_bytes(32)
        if self.track_challenges:
            now = self.clock.now()
            if len(self._challenges) > 10_000:
                self._challenges = {k: v for k, v in self._challenges.items() if v > now}
            self._challenges[c] = now + self.challenge_ttl
        return c

    def _take_challenge(self, c: bytes) -> bool:
        if not self.track_challenges:
            return True
        exp = self._challenges.pop(c, None)
        return exp is not None and exp >= self.clock.now()

    # --- verification ----------------------------------------------------------
    def on_sentinel(self, parent_id: str, hb) -> bool:
        """Fix 4: a parent's signed revocation sentinel, pushed to verifiers.
        Remembered for good: every later proof through that parent fails.

        Fix 8: the verifier holds no key for an intermediate parent, so the
        sentinel is checked against the key it carries and that key is what is
        remembered. Only the key's owner can sign "I am revoked", so accepting
        a self-signed sentinel is safe; nothing is keyed by the claimed ID."""
        if not hb.is_sentinel:
            return False
        if self.params.anchored_trust:
            root = self._keys.get(parent_id)
            if root is not None and root[0] == hb.hpk:
                hpk, vk = root
            else:
                try:
                    hpk, vk = hb.hpk, load_vk(hb.hpk)
                except Exception:
                    return False
            if not verify_heartbeat_sig(vk, hpk, hb.epoch, hb.sig):
                return False
            self._revoked_keys.add(hpk)
            return True
        entry = self._keys.get(parent_id)
        if entry is None:
            return False
        hpk, vk = entry
        if not verify_heartbeat_sig(vk, hpk, hb.epoch, hb.sig):
            return False
        self._revoked_parents.add(parent_id)
        self._revoked_keys.add(hpk)
        return True

    def _check_link(self, parent_id: Optional[str], cred: Credential, epoch: int,
                    sig: bytes, now_epoch: int, level: int,
                    entry: Optional[tuple] = None) -> Optional[VerifyResult]:
        """One parent -> child link. `entry` = (hpk, vk) of the parent when the
        caller already knows it (Fix 8: from the parent's signed credential);
        otherwise it is looked up by parent ID in the trust cache (paper)."""
        p = self.params
        if p.replay_memory and not p.anchored_trust and parent_id in self._revoked_parents:
            return VerifyResult(False, Reason.SENTINEL, level)
        r = freshness(epoch, now_epoch, p)
        if r:
            return VerifyResult(False, r, level)
        if entry is None and not p.anchored_trust:
            entry = self._keys.get(parent_id) if parent_id is not None else None
        if entry is None:
            return VerifyResult(False, Reason.NO_CACHED_KEY, level)
        hpk, vk = entry
        if p.replay_memory and hpk in self._revoked_keys:
            return VerifyResult(False, Reason.SENTINEL, level)
        if p.hb_scheme == "hashchain":                      # Fix 3
            r = self._check_chain_value(cred, epoch, sig)
            if r is not None:
                return VerifyResult(False, r, level)
        else:
            cid = cred.id if p.per_child else None          # Fix 2
            if not verify_heartbeat_sig(vk, hpk, epoch, sig, cid):
                return VerifyResult(False, Reason.BAD_HEARTBEAT_SIG, level)
        if cred.hb_binding != hb_binding(hpk, cred.id):
            return VerifyResult(False, Reason.BAD_BINDING, level)
        if p.signed_creds:                                  # Fix 1
            if cred.expires_at and self.clock.now() > cred.expires_at:
                return VerifyResult(False, Reason.CRED_EXPIRED, level)
            # A credential is immutable, so its signature is checked once and
            # remembered (keyed by the parent key and the full signed encoding).
            ck = (hpk, H(cred.encode()))
            if ck not in self._cred_ok:
                if not verify_cred_sig(vk, cred):
                    return VerifyResult(False, Reason.BAD_CRED_SIG, level)
                if len(self._cred_ok) > 100_000:
                    self._cred_ok.clear()
                self._cred_ok.add(ck)
        if p.hb_scheme == "hashchain":
            i = epoch - cred.chain_start
            if i > self._chain_cache.get(cred.chain_anchor, (0, b""))[0]:
                self._chain_cache[cred.chain_anchor] = (i, sig)
        return None

    def _check_chain_value(self, cred: Credential, epoch: int, value: bytes):
        """Fix 3: x_i must hash back to the credential's signed anchor.
        Steady state: one hash from the last verified value."""
        if not cred.chain_anchor or len(value) != 32:
            return Reason.BAD_CHAIN_VALUE
        i = epoch - cred.chain_start
        if i > cred.chain_len:
            return Reason.CHAIN_EXHAUSTED
        if i < 1:
            return Reason.BAD_CHAIN_VALUE
        cached = self._chain_cache.get(cred.chain_anchor)
        if cached is not None and cached[0] == i:
            ok = secrets.compare_digest(cached[1], value)
        elif cached is not None and cached[0] < i:
            ok = verify_from_cache(cached[1], cached[0], cred.id, i, value)
        else:
            ok = verify_chain_value(cred.chain_anchor, cred.id, i, value, cred.chain_len)
        return None if ok else Reason.BAD_CHAIN_VALUE

    def _anchored_entries(self, proof: AuthProof):
        """Fix 8: the parent key for every level, taken from the parent's own
        signed credential one level up; the top level must name a pinned root.
        Returns a list of (hpk, vk) per level, or a VerifyResult on failure.
        Every credential whose key is used here is itself checked one level up,
        so the whole chain is anchored in the root key."""
        creds = [proof.cred] + [l.cred for l in proof.ancestors]
        entries = []
        for k, cred in enumerate(creds):
            if k + 1 < len(creds):
                parent = creds[k + 1]
                if parent.id != cred.parent_id:
                    return VerifyResult(False, Reason.BROKEN_CHAIN, k + 1)
                if not parent.hpk:
                    return VerifyResult(False, Reason.MALFORMED, k + 1)
                try:
                    entries.append((parent.hpk, load_vk(parent.hpk)))
                except Exception:
                    return VerifyResult(False, Reason.MALFORMED, k + 1)
            else:
                if cred.parent_id not in self._roots:
                    return VerifyResult(False, Reason.UNTRUSTED_ROOT, k + 1)
                entries.append(self._keys[cred.parent_id])
        return entries

    def verify(self, proof: AuthProof, challenge: bytes,
               action: Optional[str] = None, channel_binding: bytes = b"") -> VerifyResult:
        if not self._take_challenge(challenge):
            return VerifyResult(False, Reason.UNKNOWN_CHALLENGE)
        # Fix 9: the proof must have been made for this verifier. (Rewriting the
        # field does not help: it is covered by the child's signature below.)
        if self.params.bind_audience and proof.audience != self.verifier_id:
            return VerifyResult(False, Reason.WRONG_AUDIENCE)
        # Fix 4: with an authenticated clock, refuse to judge freshness when
        # trusted time is not available (fail closed).
        trusted = getattr(self.clock, "trusted", None)
        if trusted is not None and not trusted():
            return VerifyResult(False, Reason.CLOCK_UNTRUSTED)
        now_epoch = epoch_of(self.clock.now(), self.params.dh)

        # Fix 4: the verifier's clock must never run backwards.
        if self.params.replay_memory:
            if now_epoch < self._max_epoch_seen:
                return VerifyResult(False, Reason.CLOCK_ROLLBACK)
            self._max_epoch_seen = now_epoch

        # Fix 6: the requested action must be the signed one and in scope, and
        # no credential in the chain may hold more than its parent.
        if self.params.bind_action:
            if action is None or proof.action != action or action not in proof.cred.scope:
                return VerifyResult(False, Reason.OUT_OF_SCOPE)
            child = proof.cred
            for i, link in enumerate(proof.ancestors, start=1):
                if not set(child.scope) <= set(link.cred.scope):
                    return VerifyResult(False, Reason.SCOPE_ESCALATION, i)
                child = link.cred

        if self.params.anchored_trust:
            # Fix 8: every level's parent key comes from the chain itself.
            entries = self._anchored_entries(proof)
            if isinstance(entries, VerifyResult):
                return entries
            levels = [(proof.cred, proof.epoch, proof.hb_sig)] + \
                     [(l.cred, l.epoch, l.sig) for l in proof.ancestors]
            for k, ((cred, ep, sig), entry) in enumerate(zip(levels, entries)):
                bad = self._check_link(cred.parent_id, cred, ep, sig, now_epoch, k, entry)
                if bad is not None:
                    return bad
            return self._check_child_sig(proof, challenge, channel_binding)

        # Steps 1-3 for the immediate parent.
        bad = self._check_link(proof.cred.parent_id, proof.cred, proof.epoch,
                               proof.hb_sig, now_epoch, 0)
        if bad is not None:
            return bad

        # Ancestor chain (O(d) signatures).
        if self.verify_chain:
            expected_parent = proof.cred.parent_id
            for i, link in enumerate(proof.ancestors, start=1):
                if link.cred.id != expected_parent:
                    return VerifyResult(False, Reason.BROKEN_CHAIN, i)
                bad = self._check_link(link.cred.parent_id, link.cred, link.epoch,
                                       link.sig, now_epoch, i)
                if bad is not None:
                    return bad
                expected_parent = link.cred.parent_id
            if expected_parent not in self._roots:
                return VerifyResult(False, Reason.BROKEN_CHAIN, len(proof.ancestors) + 1)
        return self._check_child_sig(proof, challenge, channel_binding)

    def _check_child_sig(self, proof: AuthProof, challenge: bytes,
                         channel_binding: bytes) -> VerifyResult:
        """Step 4: child signature over c || epoch || sigma_h [|| H(action)] [|| audience]."""
        try:
            child_vk = load_vk(proof.cred.pk)
        except Exception:
            return VerifyResult(False, Reason.MALFORMED)
        act = proof.action if self.params.bind_action else None
        aud = self.verifier_id if self.params.bind_audience else None
        if not verify_msg(child_vk, proof.child_sig,
                          proof_data(challenge, proof.epoch, proof.hb_sig, act, aud,
                                     channel_binding)):
            return VerifyResult(False, Reason.BAD_CHILD_SIG)
        return OK
