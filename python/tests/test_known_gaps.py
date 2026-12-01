"""Behaviour of the protocol AS WRITTEN in the paper, recorded as tests.

These tests PASS because the faithful implementation accepts these attacks.
They are here so that when you add fixes later, flipping each assertion is
the regression test for that fix. See docs/DECISIONS.md, section 'Known gaps'.
"""
from hbhc import AgentKeys, HeartbeatBundle, auth_proof, create_credential
from hbhc.clock import FuncClock


def test_gap1_unsigned_credential_can_be_minted_by_outsider(sim):
    child = sim.root.spawn("legit")
    sim.sched.run_until(1.0)
    observed = child.current_bundle(sim.sched.now())       # sniffed off the network
    mallory = AgentKeys.generate()                         # never issued by anyone
    forged = create_credential("mallory", mallory.pk, observed.hb.hpk, "root", 1)
    c = sim.verifier.issue_challenge()
    p = auth_proof(mallory, forged, observed, c)
    assert sim.verifier.verify(p, c).ok                    # accepted as written


def test_gap2_selective_revocation_bypassed_with_sibling_heartbeat(sim):
    a, b = sim.root.spawn("a"), sim.root.spawn("b")
    sim.sched.run_until(1.0)
    sim.root.revoke_child("a")
    sim.sched.run_until(30.0)
    assert not a.authenticate(sim.verifier).ok
    a.on_bundle(b.current_bundle(sim.sched.now()))         # copy sibling's heartbeat
    assert a.authenticate(sim.verifier).ok                 # accepted as written
