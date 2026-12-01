"""Algorithm 3: each check accepts the honest case and fails on its own."""
import dataclasses

import pytest

from hbhc import (AgentKeys, HeartbeatBundle, ManualClock, Params, Reason, Verifier,
                  auth_proof, create_credential, heartbeat_for_epoch, sentinel_heartbeat,
                  verify_auth)

P = Params(dh=10.0, w_max=30.0)
CH = b"\x07" * 32


@pytest.fixture
def setup(root_keys):
    ck = root_keys.derive_child("w1")
    cred = create_credential("w1", ck.pk, root_keys.hpk, "root", 1)
    return root_keys, ck, cred


def proof_at(root, ck, cred, epoch, challenge=CH):
    return auth_proof(ck, cred, HeartbeatBundle(heartbeat_for_epoch(root, epoch)), challenge)


def test_happy_path(setup):
    root, ck, cred = setup
    assert verify_auth(proof_at(root, ck, cred, 100), root.hpk, CH, t=1005, params=P).ok


@pytest.mark.parametrize("age,ok", [(0, True), (1, True), (2, True), (3, True), (4, False), (50, False)])
def test_freshness_boundary(setup, age, ok):
    root, ck, cred = setup
    r = verify_auth(proof_at(root, ck, cred, 100), root.hpk, CH, t=(100 + age) * 10 + 9.99, params=P)
    assert r.ok is ok
    if not ok:
        assert r.reason == Reason.STALE


def test_future_epoch_rejected(setup):
    root, ck, cred = setup
    r = verify_auth(proof_at(root, ck, cred, 101), root.hpk, CH, t=1009.9, params=P)
    assert not r.ok and r.reason == Reason.FUTURE
    loose = dataclasses.replace(P, reject_future=False)
    assert verify_auth(proof_at(root, ck, cred, 101), root.hpk, CH, t=1009.9, params=loose).ok


def test_sentinel_never_authenticates(setup):
    root, ck, cred = setup
    p = auth_proof(ck, cred, HeartbeatBundle(sentinel_heartbeat(root)), CH)
    r = verify_auth(p, root.hpk, CH, t=1000, params=dataclasses.replace(P, reject_future=False))
    assert not r.ok and r.reason == Reason.SENTINEL


def test_wrong_parent_key(setup):
    root, ck, cred = setup
    other = AgentKeys.from_secret(1234)
    r = verify_auth(proof_at(root, ck, cred, 100), other.hpk, CH, t=1000, params=P)
    assert r.reason == Reason.BAD_HEARTBEAT_SIG


def test_heartbeat_from_other_parent_fails(setup):
    root, ck, cred = setup
    other = AgentKeys.from_secret(1234)
    p = auth_proof(ck, cred, HeartbeatBundle(heartbeat_for_epoch(other, 100)), CH)
    assert verify_auth(p, root.hpk, CH, t=1000, params=P).reason == Reason.BAD_HEARTBEAT_SIG
    # ... and even if the verifier is pointed at the other parent, the binding fails
    assert verify_auth(p, other.hpk, CH, t=1000, params=P).reason == Reason.BAD_BINDING


def test_tampered_epoch(setup):
    root, ck, cred = setup
    p = dataclasses.replace(proof_at(root, ck, cred, 100), epoch=101)
    assert verify_auth(p, root.hpk, CH, t=1015, params=P).reason == Reason.BAD_HEARTBEAT_SIG


def test_binding_mismatch(setup):
    root, ck, cred = setup
    bad = dataclasses.replace(cred, id="w2")
    p = proof_at(root, ck, bad, 100)
    assert verify_auth(p, root.hpk, CH, t=1000, params=P).reason == Reason.BAD_BINDING


def test_child_signature_bound_to_challenge(setup):
    root, ck, cred = setup
    p = proof_at(root, ck, cred, 100, challenge=b"\x01" * 32)
    assert verify_auth(p, root.hpk, CH, t=1000, params=P).reason == Reason.BAD_CHILD_SIG


def test_wrong_child_key(setup):
    root, ck, cred = setup
    thief = AgentKeys.from_secret(777)
    p = auth_proof(thief, cred, HeartbeatBundle(heartbeat_for_epoch(root, 100)), CH)
    assert verify_auth(p, root.hpk, CH, t=1000, params=P).reason == Reason.BAD_CHILD_SIG


def test_grace_period_extends_window(setup):
    root, ck, cred = setup
    g = dataclasses.replace(P, grace_epochs=2)
    assert g.max_age == 5 and g.zombie_bound() == 60
    assert verify_auth(proof_at(root, ck, cred, 100), root.hpk, CH, t=1055, params=g).ok
    assert not verify_auth(proof_at(root, ck, cred, 100), root.hpk, CH, t=1065, params=g).ok


# --- the stateful Verifier -------------------------------------------------------

def make_verifier(root, clock):
    v = Verifier(P, clock)
    v.register_key("root", root.hpk, root=True)
    return v


def test_verifier_challenge_single_use(setup):
    root, ck, cred = setup
    clock = ManualClock(1000)
    v = make_verifier(root, clock)
    c = v.issue_challenge()
    p = proof_at(root, ck, cred, 100, c)
    assert v.verify(p, c).ok
    assert v.verify(p, c).reason == Reason.UNKNOWN_CHALLENGE, "replay"


def test_verifier_rejects_unissued_or_expired_challenge(setup):
    root, ck, cred = setup
    clock = ManualClock(1000)
    v = make_verifier(root, clock)
    assert v.verify(proof_at(root, ck, cred, 100), CH).reason == Reason.UNKNOWN_CHALLENGE
    c = v.issue_challenge()
    clock.advance(61)
    assert v.verify(proof_at(root, ck, cred, 100, c), c).reason == Reason.UNKNOWN_CHALLENGE


def test_no_cached_key_fails_closed(setup):
    root, ck, cred = setup
    v = Verifier(P, ManualClock(1000))
    c = v.issue_challenge()
    assert v.verify(proof_at(root, ck, cred, 100, c), c).reason == Reason.NO_CACHED_KEY
