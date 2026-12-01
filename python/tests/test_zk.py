"""Fix 7 (prototype): zero-knowledge chain proofs. Skipped unless zk/setup.sh has run."""
import pytest

from hbhc import Params, SimScheduler
from hbhc.clock import FuncClock
from hbhc import zk

pytestmark = pytest.mark.skipif(not zk.available(), reason="run zk/setup.sh first")

READ, PAY, DELETE = 0b001, 0b010, 0b100
P = Params(dh=10.0, w_max=30.0)            # max_age = 3 epochs, as compiled into the circuit
NOW = 1000                                 # epoch


@pytest.fixture(scope="module")
def svc():
    s = zk.ZkService()
    yield s
    s.close()


def setup(svc, scopes=(READ | PAY, READ), expires=(NOW + 100, NOW + 100), hb=(NOW - 1, NOW - 1)):
    s = SimScheduler()
    s.run_until(NOW * P.dh + 1)
    t = zk.ZkTree.build(svc, list(scopes), list(expires), list(hb))
    v = zk.ZkVerifier(P, FuncClock(s.now), svc, t.root, t.depth)
    return s, t, v


def test_honest_chain_proves_and_verifies(svc):
    _, t, v = setup(svc)
    c = v.issue_challenge()
    assert v.verify(t.prove(NOW, READ, c), READ) == (True, "ok")


def test_proof_reveals_only_public_inputs(svc):
    _, t, v = setup(svc)
    b = t.prove(NOW, READ, v.issue_challenge())
    assert len(b["publicSignals"]) == len(zk.PUBLIC)       # root, epoch, action, challenge


def test_replay_and_tampering_rejected(svc):
    _, t, v = setup(svc)
    b = t.prove(NOW, READ, v.issue_challenge())
    assert v.verify(b, READ)[0]
    assert v.verify(b, READ) == (False, "unknown_or_used_challenge")
    c2 = v.issue_challenge()
    swapped = dict(b, publicSignals=b["publicSignals"][:4] + [str(c2)])
    assert v.verify(swapped, READ) == (False, "invalid_proof")
    b3 = t.prove(NOW, READ, v.issue_challenge())
    relabel = dict(b3, publicSignals=b3["publicSignals"][:3] + [str(PAY)] + b3["publicSignals"][4:])
    assert v.verify(relabel, PAY) == (False, "invalid_proof")


def test_proof_for_another_epoch_rejected(svc):
    _, t, v = setup(svc)
    b = t.prove(NOW - 1, READ, v.issue_challenge())
    assert v.verify(b, READ) == (False, "wrong_epoch")


def test_revoked_parent_stale_heartbeat_cannot_prove(svc):
    _, t, v = setup(svc, hb=(NOW - 1, NOW - 4))
    assert t.prove(NOW, READ, v.issue_challenge()) is None
    t.heartbeat(1, NOW)                                     # parent heartbeats again
    assert v.verify(t.prove(NOW, READ, v.issue_challenge()), READ)[0]


def test_out_of_scope_and_escalation_cannot_prove(svc):
    _, t, v = setup(svc)
    assert t.prove(NOW, PAY, v.issue_challenge()) is None
    _, t2, v2 = setup(svc, scopes=(READ | PAY, READ | DELETE))
    assert t2.prove(NOW, DELETE, v2.issue_challenge()) is None
    assert t2.prove(NOW, READ, v2.issue_challenge()) is None   # the whole chain is invalid


def test_expired_credential_cannot_prove(svc):
    _, t, v = setup(svc, expires=(NOW + 100, NOW - 1))
    assert t.prove(NOW, READ, v.issue_challenge()) is None


def test_depth_one_and_three(svc):
    for scopes in ((READ,), (READ | PAY, READ | PAY, READ)):
        n = len(scopes)
        _, t, v = setup(svc, scopes=scopes, expires=(NOW + 9,) * n, hb=(NOW,) * n)
        assert v.verify(t.prove(NOW, READ, v.issue_challenge()), READ)[0]
