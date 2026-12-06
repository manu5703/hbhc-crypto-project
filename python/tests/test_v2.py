"""HBHC-v2 (Fixes 8-10): the three attacks that survive Fixes 1-7, before and
after, plus the honest protocol in every mode with v2 switched on.
The formal counterpart is formal/ (ProVerif); see docs/HBHC_V2.md."""
from dataclasses import replace

import pytest

from hbhc import Agent, AgentKeys, Network, Params, SimScheduler, TrustConflict, Verifier
from hbhc.clock import FuncClock
from hbhc.credential import Credential, cred_digest, create_credential
from hbhc.primitives import H, sign_digest
from hbhc.proof import auth_proof
from hbhc.verifier import Reason

BASE = Params(dh=2.0, w_max=6.0)
FIXES_1_TO_7 = replace(BASE, signed_creds=True, per_child_hb=True, replay_memory=True,
                       bind_action=True)
V2 = Params.v2(dh=2.0, w_max=6.0)


def world(params, *ids):
    s = SimScheduler()
    net = Network(s)
    vs = [Verifier(params, FuncClock(s.now), verifier_id=i) for i in (ids or ("v",))]
    root = Agent.root("orchestrator", params, s, net, vs)
    return s, net, vs, root


# --- F1: agent-ID collision -> root takeover (Fix 8) ----------------------------
def id_collision(params):
    s, net, (v,), root = world(params)
    good = root.spawn("good", scope=("read",))
    w = root.spawn("w", scope=("read",))
    s.run_until(1.0)
    before = good.authenticate(v, "read").reason
    fake = w.spawn("orchestrator", scope=("read",))      # compromised w names a child like the root
    s.run_until(2.0)
    after = good.authenticate(v, "read").reason
    forged_root = Agent("orchestrator", fake.keys, params, s, net, verifiers=[v])
    backdoor = forged_root.spawn("backdoor", scope=("read", "delete"))
    root.revoke_child("w")
    w.revoke()
    s.run_until(2.0 + 120.0)                               # far past the bound
    return before, after, backdoor.authenticate(v, "delete").reason


def test_f1_id_collision_breaks_fixes_1_to_7():
    assert id_collision(FIXES_1_TO_7) == (Reason.OK, Reason.BAD_HEARTBEAT_SIG, Reason.OK)


def test_f1_id_collision_fails_against_v2():
    before, after, backdoor = id_collision(V2)
    assert before == Reason.OK and after == Reason.OK      # honest tree unaffected
    assert backdoor == Reason.BAD_HEARTBEAT_SIG           # checked against the pinned root key


def test_f1_intermediate_name_collision_fails_against_v2():
    """Pinning only the root is not enough in paper mode: overwriting an
    intermediate agent's key works too. With Fix 8 there is no such entry."""
    for params, expect in ((FIXES_1_TO_7, Reason.OK), (V2, Reason.BAD_HEARTBEAT_SIG)):
        s, net, (v,), root = world(params)
        coord = root.spawn("coord", scope=("read", "delete"))
        w = root.spawn("w", scope=("read",))
        s.run_until(1.0)
        fake = w.spawn("coord", scope=("read",))           # same name as the honest coordinator
        s.run_until(2.0)
        # Attacker impersonates "coord" with its own key, reusing coord's real
        # credential and root heartbeat as the chain link above it.
        forged = Agent("coord", fake.keys, params, s, net, cred=coord.cred, verifiers=[v])
        forged.parent = coord.parent
        forged.bundles = dict(coord.bundles)
        forged.depth = coord.depth
        forged._ticking = True
        backdoor = forged.spawn("backdoor", scope=("delete",))
        forged._send_current("backdoor")
        assert backdoor.authenticate(v, "delete").reason == expect


def test_v2_root_cannot_be_repinned():
    s, net, (v,), root = world(V2)
    with pytest.raises(TrustConflict):
        Agent.root("orchestrator", V2, s, net, [v])        # new key, same root ID
    assert v.trusted_key_count() == 1


def test_v2_forged_intermediate_heartbeat_key_rejected():
    """A credential's hpk is only trusted if the parent signed it."""
    s, net, (v,), root = world(V2)
    coord = root.spawn("coord", scope=("read",))
    w = coord.spawn("w", scope=("read",))
    s.run_until(1.0)
    mallory = AgentKeys.generate()
    b = w.current_bundle(s.now())
    link = b.ancestors[0]
    swapped = replace(b, ancestors=(replace(link, cred=replace(link.cred, hpk=mallory.hpk)),))
    c = v.issue_challenge()
    p = auth_proof(w.keys, w.cred, swapped, c, "read", v.verifier_id)
    assert v.verify(p, c, "read").reason in (Reason.BAD_HEARTBEAT_SIG, Reason.BAD_CRED_SIG)


def test_v2_v1_signature_does_not_cover_v2_layout():
    keys, child = AgentKeys.generate(), AgentKeys.generate()
    c1 = create_credential("x", child.pk, keys.hpk, "p", 1, parent_keys=keys)
    c2 = replace(c1, hpk=child.hpk)                        # add hpk, keep the v1 signature
    assert cred_digest(c1) != cred_digest(c2)
    from hbhc.credential import verify_cred_sig
    assert verify_cred_sig(keys.verifying_key(), c1) and not verify_cred_sig(keys.verifying_key(), c2)


# --- F2: relaying a proof to another verifier (Fix 9) ----------------------------
def relay(params):
    s, net, (bank, evil), root = world(params, "bank", "evil-shop")
    w = root.spawn("w", scope=("pay",))
    s.run_until(1.0)
    c = bank.issue_challenge()                    # evil-shop fetches the bank's challenge
    proof = w.make_proof(c, action="pay", audience="evil-shop")  # w thinks it talks to evil-shop
    return bank.verify(proof, c, "pay").reason, (s, bank, w)


def test_f2_relay_breaks_fixes_1_to_7():
    assert relay(FIXES_1_TO_7)[0] == Reason.OK


def test_f2_relay_fails_against_v2():
    r, (s, bank, w) = relay(V2)
    assert r == Reason.WRONG_AUDIENCE
    c = bank.issue_challenge()                     # rewriting the audience field breaks the signature
    p = replace(w.make_proof(c, action="pay", audience="evil-shop"), audience="bank")
    assert bank.verify(p, c, "pay").reason == Reason.BAD_CHILD_SIG
    assert w.authenticate(bank, "pay").ok


def test_v2_channel_binding_mismatch_rejected():
    s, net, (v,), root = world(V2)
    w = root.spawn("w", scope=("read",))
    s.run_until(1.0)
    assert w.authenticate(v, "read", channel_binding=H(b"tls-exporter-1")).ok
    c = v.issue_challenge()
    p = w.make_proof(c, action="read", audience=v.verifier_id, channel_binding=H(b"tls-to-mitm"))
    assert v.verify(p, c, "read", channel_binding=H(b"tls-to-verifier")).reason == Reason.BAD_CHILD_SIG


# --- F3: parents know their children's keys (Fix 10) ----------------------------
def escrow(params):
    s, net, (v,), root = world(params)
    coord = root.spawn("coord", scope=("read", "pay"))
    w = coord.spawn("w", scope=("read", "pay"))
    s.run_until(1.0)
    stolen = coord.keys.derive_child("w")          # a compromised coordinator recomputes w's key
    c = v.issue_challenge()
    p = auth_proof(stolen, w.cred, w.current_bundle(s.now()), c, "pay",
                   v.verifier_id if params.bind_audience else None)
    return v.verify(p, c, "pay").reason


def test_f3_parent_can_sign_as_child_with_fixes_1_to_7():
    assert escrow(FIXES_1_TO_7) == Reason.OK


def test_f3_parent_cannot_sign_as_child_with_v2():
    assert escrow(V2) == Reason.BAD_CHILD_SIG


# --- the honest protocol with v2 on ------------------------------------------------
def test_v2_verifier_holds_only_the_root_key():
    for params, expect in ((FIXES_1_TO_7, 1 + 10 + 100), (V2, 1)):
        s, net, (v,), root = world(params)
        for i in range(10):
            mid = root.spawn(f"m{i}", scope=("read",))
            for j in range(10):
                mid.spawn(f"m{i}-w{j}", scope=("read",))
        assert v.trusted_key_count() == expect


def test_v2_cascade_revocation_within_bound():
    s, net, (v,), root = world(V2)
    coord = root.spawn("coord", scope=("read",))
    w = coord.spawn("w", scope=("read",))
    leaf = w.spawn("leaf", scope=("read",))
    s.run_until(10.0)
    assert all(a.authenticate(v, "read").ok for a in (coord, w, leaf))
    root.revoke()
    t, denied = 10.0, {}
    while len(denied) < 3 and t < 40:
        t = round(t + 0.05, 2)
        s.run_until(t)
        for a in (coord, w, leaf):
            if a.id not in denied and not a.authenticate(v, "read").ok:
                denied[a.id] = t - 10.0
    assert set(denied) == {"coord", "w", "leaf"}
    assert max(denied.values()) <= V2.zombie_bound() + V2.dh


def test_v2_selective_revocation_and_sentinel():
    s, net, (v,), root = world(V2)
    coord = root.spawn("coord", scope=("read",))
    a, b = coord.spawn("a", scope=("read",)), coord.spawn("b", scope=("read",))
    s.run_until(3.0)
    coord.revoke_child("a")
    s.run_until(3.0 + V2.zombie_bound() + V2.dh)
    assert not a.authenticate(v, "read").ok and b.authenticate(v, "read").ok
    saved = b.current_bundle(s.now())
    coord.revoke_explicit()                        # sentinel remembered by key (Fix 4 + 8)
    s.run_until(s.now() + 0.1)
    c = v.issue_challenge()
    p = auth_proof(b.keys, b.cred, saved, c, "read", v.verifier_id)
    assert v.verify(p, c, "read").reason == Reason.SENTINEL


def test_v2_self_signed_sentinel_for_another_key_is_ignored():
    """Anyone can send a sentinel, but only for a key they hold."""
    from hbhc.heartbeat import sentinel_heartbeat
    s, net, (v,), root = world(V2)
    coord = root.spawn("coord", scope=("read",))
    w = coord.spawn("w", scope=("read",))
    s.run_until(3.0)
    mallory = AgentKeys.generate()
    forged = replace(sentinel_heartbeat(mallory), hpk=coord.keys.hpk)   # claims to be coord's
    assert not v.on_sentinel("coord", forged)
    assert w.authenticate(v, "read").ok


def test_v2_with_hash_chains_and_threshold_root():
    for p in (Params.v2(dh=2.0, w_max=6.0, hb_scheme="hashchain", chain_len=50),):
        for threshold in (False, True):
            s = SimScheduler()
            v = Verifier(p, FuncClock(s.now), verifier_id="v")
            mk = (lambda: Agent.threshold_root("root", 2, 3, p, s, Network(s), [v])) if threshold \
                else (lambda: Agent.root("root", p, s, Network(s), [v]))
            root = mk()
            coord = root.spawn("coord", scope=("read",))
            w = coord.spawn("w", scope=("read",))
            s.run_until(5.0)
            assert coord.authenticate(v, "read").ok and w.authenticate(v, "read").ok
            assert v.trusted_key_count() == 1


def test_v2_threshold_root_ecdsa_heartbeats():
    s = SimScheduler()
    v = Verifier(V2, FuncClock(s.now), verifier_id="v")
    root = Agent.threshold_root("root", 2, 3, V2, s, Network(s), [v])
    w = root.spawn("coord", scope=("read",)).spawn("w", scope=("read",))
    s.run_until(5.0)
    assert w.authenticate(v, "read").ok


def test_v2_oauth_token_carries_heartbeat_key_and_audience():
    from hbhc.integration_oauth import ResourceServer, issue_hbhc_token
    s, net, (v,), root = world(V2)
    w = root.spawn("w", scope=("read",))
    s.run_until(3.0)
    issuer = AgentKeys.generate()
    tok = issue_hbhc_token(issuer.sk_obj, w.cred, root.keys.hpk, V2, now=s.now())
    rs = ResourceServer(issuer.pk, v)
    c = v.issue_challenge()
    assert rs.authorize(tok, w.make_proof(c, action="read", audience=v.verifier_id), c, "read").ok
    c = v.issue_challenge()
    assert rs.authorize(tok, w.make_proof(c, action="read", audience="other"), c,
                        "read").reason == Reason.WRONG_AUDIENCE


def test_v2_proof_json_roundtrip():
    from hbhc.proof import AuthProof
    s, net, (v,), root = world(V2)
    w = root.spawn("coord", scope=("read",)).spawn("w", scope=("read",))
    s.run_until(3.0)
    c = v.issue_challenge()
    p = w.make_proof(c, action="read", audience=v.verifier_id)
    assert v.verify(AuthProof.from_json(p.to_json()), c, "read").ok


def test_v2_requires_signed_credentials():
    with pytest.raises(ValueError):
        Params(anchored_trust=True)
