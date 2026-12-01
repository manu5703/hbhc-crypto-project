"""The improvements: each known attack must FAIL once its switch is on, and the
honest protocol (authentication, revocation within the bound) must still work
with every switch on. test_known_gaps.py keeps the paper-mode behaviour."""
from dataclasses import replace

from hbhc import Agent, AgentKeys, Network, Params, SimScheduler, Verifier, auth_proof
from hbhc.clock import FuncClock
from hbhc.credential import create_credential
from hbhc.hashchain import HashChain, verify_chain_value, verify_from_cache
from hbhc.verifier import Reason

BASE = Params(dh=2.0, w_max=6.0)
ALL = replace(BASE, signed_creds=True, per_child_hb=True, replay_memory=True,
              bind_action=True)


def world(params, offset=None):
    s = SimScheduler()
    off = offset if offset is not None else [0.0]
    v = Verifier(params, FuncClock(lambda: s.now() + off[0]))
    root = Agent.root("root", params, s, Network(s), [v])
    return s, v, root


def test_fix1_outsider_cannot_mint_credential():
    s, v, root = world(replace(BASE, signed_creds=True))
    child = root.spawn("legit")
    s.run_until(1.0)
    observed = child.current_bundle(s.now())
    mallory = AgentKeys.generate()
    forged = create_credential("mallory", mallory.pk, observed.hb.hpk, "root", 1)
    c = v.issue_challenge()
    r = v.verify(auth_proof(mallory, forged, observed, c), c)
    assert r.reason == Reason.BAD_CRED_SIG
    assert child.authenticate(v).ok


def test_fix1_expired_credential_rejected():
    s, v, root = world(replace(BASE, signed_creds=True))
    child = root.spawn("temp", expires_at=5.0)
    s.run_until(3.0)
    assert child.authenticate(v).ok
    s.run_until(6.0)
    assert child.authenticate(v).reason == Reason.CRED_EXPIRED


def test_fix2_sibling_heartbeat_rejected():
    s, v, root = world(replace(BASE, per_child_hb=True))
    a, b = root.spawn("a"), root.spawn("b")
    s.run_until(1.0)
    root.revoke_child("a")
    s.run_until(30.0)
    assert not a.authenticate(v).ok
    a.on_bundle(b.current_bundle(s.now()))
    assert a.authenticate(v).reason == Reason.BAD_HEARTBEAT_SIG
    assert b.authenticate(v).ok


def test_fix4_sentinel_remembered_by_verifier():
    s, v, root = world(replace(BASE, replay_memory=True))
    coord = root.spawn("coord")
    w = coord.spawn("w")
    s.run_until(5.0)
    saved = w.current_bundle(s.now())
    coord.revoke_explicit()
    s.run_until(5.1)
    c = v.issue_challenge()
    assert v.verify(auth_proof(w.keys, w.cred, saved, c), c).reason == Reason.SENTINEL


def test_fix4_clock_rollback_fails_closed():
    off = [0.0]
    s, v, root = world(replace(BASE, replay_memory=True), off)
    w = root.spawn("w")
    s.run_until(10.0)
    saved = w.current_bundle(s.now())
    root.revoke()
    s.run_until(30.0)
    assert not w.authenticate(v).ok
    off[0] = -19.0
    c = v.issue_challenge()
    assert v.verify(auth_proof(w.keys, w.cred, saved, c), c).reason == Reason.CLOCK_ROLLBACK


def test_fix6_scope_and_escalation():
    s, v, root = world(replace(BASE, signed_creds=True, bind_action=True))
    coord = root.spawn("coord", scope=("read", "email"))
    w = coord.spawn("w", scope=("read",))
    rogue = coord.spawn("rogue", scope=("read", "delete"))
    s.run_until(3.0)
    assert w.authenticate(v, "read").ok
    assert w.authenticate(v, "email").reason == Reason.OUT_OF_SCOPE
    assert w.authenticate(v).reason == Reason.OUT_OF_SCOPE          # no action named
    assert rogue.authenticate(v, "delete").reason == Reason.SCOPE_ESCALATION


def test_fix6_action_cannot_be_swapped_after_signing():
    s, v, root = world(replace(BASE, signed_creds=True, bind_action=True))
    w = root.spawn("w", scope=("read", "email"))
    s.run_until(3.0)
    c = v.issue_challenge()
    p = w.make_proof(c, action="read")
    p = replace(p, action="email")                                  # tampered in transit
    assert v.verify(p, c, "email").reason == Reason.BAD_CHILD_SIG


def test_all_fixes_on_honest_tree_works_and_cascade_holds_bound():
    s, v, root = world(ALL)
    coord = root.spawn("coord", scope=("read",))
    w = coord.spawn("w", scope=("read",))
    s.run_until(10.0)
    assert coord.authenticate(v, "read").ok and w.authenticate(v, "read").ok
    root.revoke()
    t, denied = 10.0, {}
    while len(denied) < 2 and t < 40:
        t = round(t + 0.05, 2)
        s.run_until(t)
        for a in (coord, w):
            if a.id not in denied and not a.authenticate(v, "read").ok:
                denied[a.id] = t - 10.0
    assert set(denied) == {"coord", "w"}
    assert max(denied.values()) <= ALL.zombie_bound() + ALL.dh   # one-epoch cascade slack


def test_fix3_hash_chain():
    ch = HashChain.new("w", 100)
    for i in (1, 7, 50, 100):
        assert verify_chain_value(ch.anchor, "w", i, ch.value_at(i), 100)
    assert verify_from_cache(ch.value_at(6), 6, "w", 7, ch.value_at(7))
    assert not verify_chain_value(ch.anchor, "w", 8, ch.value_at(7), 100)   # replay as next
    assert not verify_chain_value(ch.anchor, "other", 7, ch.value_at(7), 100)  # other child
    assert not verify_chain_value(ch.anchor, "w", 101, ch.value_at(100), 100)  # expired


# --- Fix 3 wired into agents ---------------------------------------------------
CHAIN = replace(BASE, signed_creds=True, hb_scheme="hashchain", chain_len=50)


def test_fix3_hashchain_mode_authenticates_and_revokes_within_bound():
    s, v, root = world(CHAIN)
    coord = root.spawn("coord")
    w = coord.spawn("w")
    s.run_until(5.0)
    b = w.current_bundle(s.now())
    assert b.hb.encode().__len__() == 40
    assert coord.authenticate(v).ok and w.authenticate(v).ok
    root.revoke()
    t = 5.0
    while w.authenticate(v).ok and t < 30:
        t = round(t + 0.05, 2)
        s.run_until(t)
    assert t - 5.0 <= CHAIN.zombie_bound() + CHAIN.dh


def test_fix3_forged_or_replayed_chain_value_rejected():
    import os
    s, v, root = world(CHAIN)
    w = root.spawn("w")
    s.run_until(5.0)
    older = w.bundles[min(w.bundles)].hb.sig            # an earlier chain value
    for bad in (os.urandom(32), older):
        c2 = v.issue_challenge()
        forged = auth_proof(w.keys, w.cred, replace(w.current_bundle(s.now()),
                            hb=replace(w.current_bundle(s.now()).hb, sig=bad)), c2)
        assert v.verify(forged, c2).reason == Reason.BAD_CHAIN_VALUE


def test_fix3_chain_value_for_another_child_rejected():
    s, v, root = world(CHAIN)
    a, b = root.spawn("a"), root.spawn("b")
    s.run_until(5.0)
    root.revoke_child("a")
    s.run_until(20.0)
    a.on_bundle(b.current_bundle(s.now()))
    assert a.authenticate(v).reason == Reason.BAD_CHAIN_VALUE
    assert b.authenticate(v).ok


def test_fix3_credential_dies_when_chain_runs_out():
    s, v, root = world(replace(CHAIN, chain_len=4))
    w = root.spawn("w")
    s.run_until(5.0)
    assert w.authenticate(v).ok
    s.run_until(20.0)                     # chain ended at epoch 3; no new values exist
    assert not w.authenticate(v).ok


def test_fix3_parameter_requires_signed_credentials():
    import pytest
    with pytest.raises(ValueError):
        Params(hb_scheme="hashchain")


# --- Fix 4: authenticated time ----------------------------------------------------
def _clock_with(sources, s):
    from hbhc.trusted_time import AuthenticatedClock
    c = AuthenticatedClock(sources, s.now)
    c.sync()
    return c


def test_fix4_forged_time_reply_rejected_and_lying_server_outvoted():
    from hbhc.primitives import sign_msg
    from hbhc.trusted_time import TimeResponse, TimeServer, TimeSource, _signed_bytes
    s = SimScheduler()
    s.run_until(100.0)
    good = [TimeServer(f"s{i}", s.now) for i in range(3)]
    mallory = AgentKeys.generate()

    def mitm(nonce):
        mid = s.now() - 19
        return TimeResponse(mid, 0.01, sign_msg(mallory.sk_obj, _signed_bytes(nonce, mid, 0.01)))
    c = _clock_with([TimeSource(mitm, good[0].pk)] +
                    [TimeSource(g.respond, g.pk) for g in good[1:]], s)
    assert c.trusted() and abs(c.now() - s.now()) < 1e-6 and c.rejected == 1
    liar = TimeServer("liar", s.now, offset=-19)
    c = _clock_with([TimeSource(liar.respond, liar.pk)] +
                    [TimeSource(g.respond, g.pk) for g in good[1:]], s)
    assert c.trusted() and abs(c.now() - s.now()) < 1e-6


def test_fix4_verifier_fails_closed_without_trusted_time():
    from hbhc.trusted_time import TimeServer, TimeSource
    s = SimScheduler()
    good = [TimeServer(f"s{i}", s.now) for i in range(3)]
    srcs = [TimeSource(g.respond, g.pk) for g in good]
    clock = _clock_with(srcs, s)
    v = Verifier(BASE, clock)
    root = Agent.root("root", BASE, s, Network(s), [v])
    w = root.spawn("w")
    s.run_until(3.0)
    assert w.authenticate(v).ok
    for src in srcs:                       # attacker blocks every time source
        src.ask = lambda nonce: None
    clock.sync()
    assert w.authenticate(v).reason == Reason.CLOCK_UNTRUSTED


# --- Fix 5: threshold root ----------------------------------------------------------
def test_fix5_threshold_root_tree_works_in_every_mode():
    for p in (BASE, ALL, replace(CHAIN, replay_memory=True)):
        s = SimScheduler()
        v = Verifier(p, FuncClock(s.now))
        root = Agent.threshold_root("root", 2, 3, p, s, Network(s), [v])
        coord = root.spawn("coord", scope=("read",))
        w = coord.spawn("w", scope=("read",))
        s.run_until(5.0)
        act = "read" if p.bind_action else None
        assert coord.authenticate(v, act).ok and w.authenticate(v, act).ok


def test_fix5_one_stolen_share_cannot_mint_an_agent():
    import dataclasses
    from hbhc.credential import cred_digest
    from hbhc.threshold import Operator, ThresholdRootSigner
    p = replace(BASE, signed_creds=True)
    s = SimScheduler()
    v = Verifier(p, FuncClock(s.now))
    root = Agent.threshold_root("root", 2, 3, p, s, Network(s), [v])
    legit = root.spawn("legit")
    s.run_until(3.0)
    stolen = root.keys.signer.operators[0]
    thief = ThresholdRootSigner(1, [Operator(stolen.index, stolen.share)],
                                root.keys.signer.group_pk, root.keys.signer.verification_shares)
    mallory = AgentKeys.generate()
    cred = create_credential("backdoor", mallory.pk, root.keys.hpk, "root", 1)
    cred = dataclasses.replace(cred, parent_sig=thief.sign(cred_digest(cred)))
    bundle = legit.current_bundle(s.now())
    c = v.issue_challenge()
    r = v.verify(auth_proof(mallory, cred, bundle, c), c)
    assert r.reason == Reason.BAD_CRED_SIG


def test_fix5_root_cannot_sign_below_threshold():
    import pytest
    from hbhc.threshold import ThresholdUnavailable
    s = SimScheduler()
    p = replace(BASE, signed_creds=True)
    v = Verifier(p, FuncClock(s.now))
    root = Agent.threshold_root("root", 2, 3, p, s, Network(s), [v])
    for op in root.keys.signer.operators[1:]:
        op.online = False
    with pytest.raises(ThresholdUnavailable):
        root.spawn("w")


# --- OAuth carries the fixed credential -----------------------------------------------
def test_oauth_with_signed_scoped_credentials():
    from hbhc.integration_oauth import ResourceServer, issue_hbhc_token
    s, v, root = world(ALL)
    w = root.spawn("w", scope=("read",))
    s.run_until(3.0)
    issuer = AgentKeys.generate()
    tok = issue_hbhc_token(issuer.sk_obj, w.cred, root.keys.hpk, ALL, now=s.now())
    rs = ResourceServer(issuer.pk, v)
    c = v.issue_challenge()
    assert rs.authorize(tok, w.make_proof(c, action="read"), c, "read").ok
    c = v.issue_challenge()
    assert rs.authorize(tok, w.make_proof(c, action="write"), c, "write").reason == Reason.OUT_OF_SCOPE


def test_fix5_root_below_quorum_stops_heartbeats_so_tree_expires():
    s = SimScheduler()
    v = Verifier(BASE, FuncClock(s.now))
    root = Agent.threshold_root("root", 2, 3, BASE, s, Network(s), [v])
    w = root.spawn("w")
    s.run_until(5.0)
    assert w.authenticate(v).ok
    for op in root.keys.signer.operators[1:]:
        op.online = False                     # quorum lost
    s.run_until(5.0 + BASE.zombie_bound() + BASE.dh)
    assert not w.authenticate(v).ok
