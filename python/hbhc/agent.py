"""Agents, heartbeat loop, revocation modes and the state machine (paper Sec. 4).

State machine (per agent):
    Active      holds a fresh heartbeat and can authenticate
    Zombie      an ancestor was revoked but the agent still holds a fresh heartbeat
    Terminated  heartbeat expired (or explicit sentinel received): every proof fails
Transitions: Active -> Zombie (parent revoked), Zombie -> Terminated (freshness
window passes), Active -> Terminated (delivery failure longer than W_max,
fail-secure). A Terminated agent returns to Active only when a new heartbeat
signed by its parent arrives (Invariant 2).

Revocation modes:
    revoke()            implicit: stop producing heartbeats (primary mode)
    revoke_explicit()   send a sentinel heartbeat (epoch 2^64-1), then stop
    revoke_child(id)    selective: withhold heartbeats from one child

Honest agents stop emitting heartbeats to their own children while they are
not Active themselves, and the verifier also checks every ancestor link, so a
root revocation reaches all levels within one bound.
"""
from __future__ import annotations

from enum import Enum
from typing import Optional

from .clock import epoch_of
from .credential import Credential, create_credential
from .hashchain import ChainHeartbeat, HashChain, verify_chain_value
from .heartbeat import Heartbeat, heartbeat_for_epoch, sentinel_heartbeat, verify_heartbeat_sig
from .keys import AgentKeys
from .params import Params
from .primitives import load_vk
from .proof import AuthProof, ChainLink, HeartbeatBundle, auth_proof
from .transport import Network
from .verifier import Reason, Verifier, VerifyResult


class AgentState(str, Enum):
    ACTIVE = "active"
    ZOMBIE = "zombie"
    TERMINATED = "terminated"


class Agent:
    def __init__(self, agent_id: str, keys: AgentKeys, params: Params, sched, network: Network,
                 cred: Optional[Credential] = None, parent: Optional["Agent"] = None,
                 verifiers: Optional[list[Verifier]] = None, buffer_epochs: int = 1,
                 heartbeat_phase: float = 0.0, verify_on_receipt: bool = False):
        self.id = agent_id
        self.keys = keys
        self.params = params
        self.sched = sched
        self.network = network
        self.cred = cred
        self.parent = parent
        self.depth = 0 if parent is None else parent.depth + 1
        self.verifiers = verifiers if verifiers is not None else []
        self.buffer_epochs = max(1, buffer_epochs)
        self.heartbeat_phase = heartbeat_phase
        self.verify_on_receipt = verify_on_receipt
        self.children: dict[str, Agent] = {}

        self.revoked = False          # operator revoked this agent (stops heartbeats)
        self.terminated = False       # received an explicit sentinel
        self.withheld: set[str] = set()
        self.revoked_at: Optional[float] = None
        self.bundles: dict[int, HeartbeatBundle] = {}
        self._signed: dict[tuple, Heartbeat] = {}
        self._chains: dict[str, tuple[HashChain, int]] = {}   # Fix 3: child -> (chain, start)
        self._ticking = False
        # Parent's heartbeat-verification key (ECDSA, or Schnorr for a threshold root).
        self._parent_vk = parent.keys.verifying_key() if parent else None
        self.heartbeats_sent = 0
        self._last_push: Optional[tuple] = None

    # --- construction ----------------------------------------------------------
    @classmethod
    def root(cls, agent_id: str, params: Params, sched, network: Network,
             verifiers: Optional[list[Verifier]] = None, keys: Optional[AgentKeys] = None,
             **kw) -> "Agent":
        a = cls(agent_id, keys or AgentKeys.generate(), params, sched, network,
                verifiers=verifiers, **kw)
        for v in a.verifiers:
            v.register_key(agent_id, a.keys.hpk, root=True, vk=a.keys.verifying_key())
        return a

    @classmethod
    def threshold_root(cls, agent_id: str, t: int, n: int, params: Params, sched,
                       network: Network, verifiers: Optional[list[Verifier]] = None,
                       **kw) -> "Agent":
        """Fix 5: a root whose signing key is split t-of-n among operators."""
        from .threshold import ThresholdRootKeys
        return cls.root(agent_id, params, sched, network, verifiers,
                        keys=ThresholdRootKeys.create(t, n), **kw)

    def spawn(self, child_id: str, register: bool = True, scope: tuple = (),
              expires_at: float = 0.0, **kw) -> "Agent":
        """Derive the child's keys, issue its credential, start heartbeats.
        Fix 1: with params.signed_creds the parent signs the credential.
        Fix 10: with params.self_keys the child generates its own key pair and
        hands the parent only its public keys (like a certificate request), so
        no ancestor can sign as the child. Fix 8: the credential also
        certifies the child's heartbeat key, and nothing is registered with
        verifiers, which trust only the root."""
        keys = AgentKeys.generate() if self.params.self_keys else self.keys.derive_child(child_id)
        chain_kw = {}
        if self.params.hb_scheme == "hashchain":            # Fix 3
            chain = HashChain.new(child_id, self.params.chain_len)
            start = epoch_of(self.sched.now(), self.params.dh) - 1   # current epoch -> x_1
            self._chains[child_id] = (chain, start)
            chain_kw = dict(chain_anchor=chain.anchor, chain_start=start,
                            chain_len=chain.length)
        cred = create_credential(child_id, keys.pk, self.keys.hpk, self.id, self.depth + 1,
                                 parent_keys=self.keys if self.params.signed_creds else None,
                                 scope=scope, expires_at=expires_at,
                                 child_hpk=keys.hpk if self.params.anchored_trust else b"",
                                 **chain_kw)
        kw.setdefault("buffer_epochs", self.buffer_epochs)
        kw.setdefault("heartbeat_phase", self.heartbeat_phase)
        child = Agent(child_id, keys, self.params, self.sched, self.network, cred=cred,
                      parent=self, verifiers=self.verifiers, **kw)
        self.children[child_id] = child
        if register and not self.params.anchored_trust:
            for v in self.verifiers:  # trust establishment: cache child's hpk
                v.register_key(child_id, keys.hpk)
        if self._ticking:
            self._send_current(child_id)
        else:
            self.start_heartbeats()
        return child

    def _send_current(self, child_id: str) -> None:
        now = self.sched.now()
        if not self.can_emit(now):
            return
        e = epoch_of(now, self.params.dh)
        links = self._ancestor_links(now)
        child = self.children[child_id]
        for ep in range(e, e + self.buffer_epochs):
            hb = self._heartbeat(ep, self._hb_target(child_id))
            if hb is None:
                continue
            b = HeartbeatBundle(hb, links)
            self.network.channel(self.id, child_id).deliver(child.on_bundle, b, b.wire_size())

    # --- heartbeat production -------------------------------------------------
    def start_heartbeats(self) -> None:
        if self._ticking:
            return
        self._ticking = True
        e = epoch_of(self.sched.now(), self.params.dh)
        self._tick(e, immediate=True)

    def _hb_target(self, child_id: str) -> Optional[str]:
        """Fix 2: heartbeats are addressed per child (also always with hash chains)."""
        return child_id if self.params.per_child else None

    def _heartbeat(self, epoch: int, child_id: Optional[str] = None):
        """Heartbeat for (epoch, child). ECDSA: sign it. Hash chain (Fix 3): release
        the chain value for that epoch; None once the chain is used up."""
        key = (epoch, child_id)
        hb = self._signed.get(key)
        if hb is None:
            if self.params.hb_scheme == "hashchain":
                chain, start = self._chains[child_id]
                i = epoch - start
                if not 1 <= i <= chain.length:
                    return None
                hb = ChainHeartbeat(epoch, chain.value_at(i), self.keys.hpk)
            else:
                try:
                    hb = heartbeat_for_epoch(self.keys, epoch, child_id)
                except Exception as e:     # threshold root below quorum: send nothing
                    if type(e).__name__ == "ThresholdUnavailable":
                        return None
                    raise
            self._signed[key] = hb
            for old in [k for k in self._signed if k[0] < epoch - 2]:
                del self._signed[old]
        return hb

    def _ancestor_links(self, now: float) -> tuple[ChainLink, ...]:
        if self.parent is None:
            return ()
        b = self.current_bundle(now)
        if b is None:
            return ()
        return (ChainLink(self.cred, b.hb.epoch, b.hb.sig),) + b.ancestors

    def can_emit(self, now: float) -> bool:
        """Honest agents heartbeat their children only while they themselves hold
        a fresh heartbeat. Uses local knowledge only (an agent cannot observe that
        an ancestor was revoked; Zombie is an observer's notion)."""
        if self.revoked or self.terminated:
            return False
        return self.parent is None or self.holds_fresh_heartbeat(now)

    def _emit(self, epoch: int, now: float) -> None:
        """Push heartbeat(s) for `epoch` (+ buffer) with current ancestor links.
        Skips a push identical to the last one (same epoch, same ancestor epochs)."""
        if not self.children or not self.can_emit(now):
            return
        links = self._ancestor_links(now)
        key = (epoch, tuple(l.epoch for l in links))
        if key == self._last_push:
            return
        self._last_push = key
        for e in range(epoch, epoch + self.buffer_epochs):
            for cid, child in self.children.items():
                if cid in self.withheld:
                    continue
                hb = self._heartbeat(e, self._hb_target(cid))
                if hb is None:
                    continue
                bundle = HeartbeatBundle(hb, links)
                self.network.channel(self.id, cid).deliver(child.on_bundle, bundle,
                                                           bundle.wire_size())
                self.heartbeats_sent += 1

    def _tick(self, epoch: int, immediate: bool = False) -> None:
        if self.revoked or self.terminated:
            return
        self._emit(epoch, self.sched.now())
        nxt = epoch + 1
        self.sched.call_at(nxt * self.params.dh + self.heartbeat_phase, self._tick, nxt)

    # --- heartbeat receipt ------------------------------------------------------
    def on_bundle(self, bundle: HeartbeatBundle) -> None:
        hb = bundle.hb
        me = self.id if self.params.per_child else None
        if hb.is_sentinel:
            if verify_heartbeat_sig(self._parent_vk, hb.hpk, hb.epoch, hb.sig, me):
                self._graceful_shutdown()
            return
        if self.verify_on_receipt and not self._heartbeat_valid(hb, me):
            return
        now = self.sched.now()
        prev = self.current_bundle(now)
        self.bundles[hb.epoch] = bundle
        keep = self.params.max_age + self.buffer_epochs + 2
        if len(self.bundles) > keep:
            for old in sorted(self.bundles)[:-keep]:
                del self.bundles[old]
        # Relay: an intermediate agent re-pushes as soon as a newer parent
        # heartbeat arrives, so its children's ancestor links never lag an epoch
        # behind because of tick ordering or network latency.
        if self._ticking and self.children and (prev is None or self.current_bundle(now) is not prev):
            self._emit(epoch_of(now, self.params.dh), now)

    def _heartbeat_valid(self, hb, me: Optional[str]) -> bool:
        if isinstance(hb, ChainHeartbeat):                    # Fix 3
            c = self.cred
            return verify_chain_value(c.chain_anchor, self.id, hb.epoch - c.chain_start,
                                      hb.sig, c.chain_len)
        return verify_heartbeat_sig(self._parent_vk, hb.hpk, hb.epoch, hb.sig, me)

    def current_bundle(self, now: float) -> Optional[HeartbeatBundle]:
        """Newest heartbeat whose epoch is not in the future (buffer-aware)."""
        ne = epoch_of(now, self.params.dh)
        best = None
        for e in self.bundles:
            if e <= ne and (best is None or e > best):
                best = e
        return self.bundles.get(best) if best is not None else None

    # --- state machine ----------------------------------------------------------
    def ancestor_revoked(self) -> bool:
        p = self.parent
        while p is not None:
            if p.revoked or p.terminated:
                return True
            p = p.parent
        return False

    def holds_fresh_heartbeat(self, now: float) -> bool:
        b = self.current_bundle(now)
        if b is None:
            return False
        ne = epoch_of(now, self.params.dh)
        if ne - b.epoch > self.params.max_age:
            return False
        return all(ne - l.epoch <= self.params.max_age for l in b.ancestors)

    def state(self, now: Optional[float] = None) -> AgentState:
        now = self.sched.now() if now is None else now
        if self.parent is None:
            return AgentState.TERMINATED if (self.revoked or self.terminated) else AgentState.ACTIVE
        if self.terminated or not self.holds_fresh_heartbeat(now):
            return AgentState.TERMINATED
        if self.ancestor_revoked():
            return AgentState.ZOMBIE
        return AgentState.ACTIVE

    # --- authentication ---------------------------------------------------------
    def make_proof(self, challenge: bytes, now: Optional[float] = None,
                   action: Optional[str] = None, audience: Optional[str] = None,
                   channel_binding: bytes = b"") -> Optional[AuthProof]:
        """A (possibly zombie or compromised) agent always *tries*; the verifier decides.
        Fix 9: `audience` is the verifier the agent is actually connected to;
        an honest agent sets it itself and never takes it from the peer."""
        now = self.sched.now() if now is None else now
        b = self.current_bundle(now)
        if b is None or self.cred is None:
            return None
        # Paper mode has no notion of actions: the proof is the paper's proof.
        act = action if self.params.bind_action else None
        aud = audience if self.params.bind_audience else None
        return auth_proof(self.keys, self.cred, b, challenge, act, aud, channel_binding)

    def authenticate(self, verifier: Verifier, action: Optional[str] = None,
                     channel_binding: bytes = b"") -> VerifyResult:
        c = verifier.issue_challenge()
        p = self.make_proof(c, action=action, audience=verifier.verifier_id,
                            channel_binding=channel_binding)
        if p is None:
            return VerifyResult(False, Reason.NO_HEARTBEAT)
        return verifier.verify(p, c, action, channel_binding)

    # --- revocation ---------------------------------------------------------------
    def revoke(self) -> None:
        """Implicit revocation: stop heartbeats."""
        self.revoked = True
        self.revoked_at = self.sched.now()

    def revoke_explicit(self) -> None:
        """Explicit revocation: sentinel heartbeat to every child, then stop."""
        for cid, child in self.children.items():
            sent = sentinel_heartbeat(self.keys, self._hb_target(cid))
            self.network.channel(self.id, cid).deliver(child.on_bundle, HeartbeatBundle(sent))
        if self.params.replay_memory:          # Fix 4: tell verifiers too
            for v in self.verifiers:
                v.on_sentinel(self.id, sentinel_heartbeat(self.keys))
        self.revoke()

    def revoke_child(self, child_id: str) -> None:
        """Selective revocation: withhold heartbeats from one child."""
        self.withheld.add(child_id)

    def _graceful_shutdown(self) -> None:
        self.terminated = True
        self.revoked_at = self.sched.now()
        for cid, child in self.children.items():
            sent = sentinel_heartbeat(self.keys, self._hb_target(cid))
            self.network.channel(self.id, cid).deliver(child.on_bundle, HeartbeatBundle(sent))
        if self.params.replay_memory:
            for v in self.verifiers:
                v.on_sentinel(self.id, sentinel_heartbeat(self.keys))
        self.bundles.clear()

    # --- helpers -------------------------------------------------------------------
    def descendants(self) -> list["Agent"]:
        out = []
        for c in self.children.values():
            out.append(c)
            out.extend(c.descendants())
        return out


def cred_parent_hpk(parent: Optional[Agent]) -> bytes:
    return parent.keys.hpk if parent else b""
