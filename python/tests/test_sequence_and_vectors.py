import json
import os

from hbhc import AgentKeys, HeartbeatBundle, auth_proof, create_credential
from hbhc.sequence import SeqParent, SeqVerifier
from hbhc.vectors import make_vectors


def test_sequence_variant_rules():
    root = AgentKeys.from_secret(42)
    ck = root.derive_child("c")
    cred = create_credential("c", ck.pk, root.hpk, "root", 1)
    par, ver = SeqParent(root), SeqVerifier(k=3)
    ver.register_key("root", root.hpk)
    hb1 = par.next_heartbeat()
    c = b"\x00" * 32
    p1 = auth_proof(ck, cred, HeartbeatBundle(hb1), c)
    assert ver.verify(p1, c).ok
    assert not ver.verify(p1, c).ok, "s must strictly increase"
    for _ in range(3):
        hb = par.next_heartbeat()        # s = 4
    assert ver.verify(auth_proof(ck, cred, HeartbeatBundle(hb), c), c).ok   # jump of 3 ok
    for _ in range(4):
        hb = par.next_heartbeat()        # s = 8
    assert not ver.verify(auth_proof(ck, cred, HeartbeatBundle(hb), c), c).ok  # jump of 4


def test_vectors_are_stable():
    """The committed vectors file must match what the code produces."""
    path = os.path.join(os.path.dirname(__file__), "..", "..", "docs", "test_vectors.json")
    if not os.path.exists(path):
        import pytest
        pytest.skip("run: python -m hbhc.vectors > docs/test_vectors.json")
    with open(path, encoding="utf-8") as f:
        committed = json.load(f)
    fresh = json.loads(json.dumps(make_vectors()))
    # The threshold signature uses a fresh dealer and random nonces, so it differs
    # on every run; hbhc-vectors verifies it rather than comparing bytes.
    for d in (committed, fresh):
        d.get("fixed", {}).pop("threshold", None)
    assert committed == fresh
