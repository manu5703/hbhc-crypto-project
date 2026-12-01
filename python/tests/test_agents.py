"""Agent behaviour: revocation modes, state machine, bounds, hierarchy."""
import random

import pytest
from hypothesis import given, settings, strategies as st

from hbhc import (Agent, AgentState, Channel, DualPath, Network, Params, Reason,
                  SimScheduler, SkewedClock, Verifier)
from hbhc.clock import FuncClock


def first_denial(agent, verifier, sched, step=0.01, horizon=200.0):
    t0 = sched.now()
    t = t0
    while t - t0 < horizon:
        if not agent.authenticate(verifier).ok:
            return t - t0
        t += step
        sched.run_until(t)
    raise AssertionError("never denied")


def permanent_denial(agent, verifier, sched, step=0.05, horizon=200.0):
    """Time from revocation until the agent never authenticates again
    (last success + one step). Under verifier lag this differs from the
    first failure, because a lagging verifier briefly sees fresh heartbeats
    as future-dated and rejects them."""
    t0 = sched.now()
    t = t0
    last_ok = None
    while t - t0 < horizon:
        if agent.authenticate(verifier).ok:
            last_ok = t - t0
        t += step
        sched.run_until(t)
    assert last_ok is not None
    return last_ok + step


def world(dh=2.0, w_max=6.0, offset=0.0, **vk):
    p = Params(dh=dh, w_max=w_max)
    s = SimScheduler()
    net = Network(s)
    v = Verifier(p, SkewedClock(FuncClock(s.now), offset), **vk)
    root = Agent.root("root", p, s, net, [v])
    return p, s, net, v, root


def test_implicit_revocation_worst_case_equals_bound():
    p, s, net, v, root = world()
    c = root.spawn("c")
    s.run_until(10.0)            # exactly at an epoch boundary, right after a heartbeat
    root.revoke()
    w = first_denial(c, v, s)
    assert p.w_max < w <= p.zombie_bound() + 0.011
    assert w == pytest.approx(8.0, abs=0.02)


@settings(max_examples=25, deadline=None)
@given(phase=st.floats(min_value=0.0, max_value=1.999))
def test_zombie_window_within_theorem_1(phase):
    """Theorem 1: W_max < W_z <= W_max + Dh for any revocation phase (eps = 0)."""
    p, s, net, v, root = world()
    c = root.spawn("c")
    s.run_until(10.0 + phase)
    root.revoke()
    w = first_denial(c, v, s, step=0.02)
    assert p.w_max - 0.02 <= w <= p.zombie_bound() + 0.02


def test_state_machine_active_zombie_terminated():
    p, s, net, v, root = world()
    c = root.spawn("c")
    s.run_until(1.0)
    assert c.state() == AgentState.ACTIVE
    root.revoke()
    assert c.state() == AgentState.ZOMBIE
    s.run_until(1.0 + 8.0)
    assert c.state() == AgentState.TERMINATED


def test_partition_tolerance_ages_0_to_3_then_4_fails():
    """Sec. 6.2.2: one heartbeat, then full partition; ages 0-3 OK, age 4 fails."""
    p, s, net, v, root = world()
    c = root.spawn("c")                  # receives the epoch-0 heartbeat at t=0
    net.partition("c")
    results = {}
    for age in range(6):
        s.run_until(age * p.dh + 0.5)
        results[age] = c.authenticate(v).ok
    assert results == {0: True, 1: True, 2: True, 3: True, 4: False, 5: False}


def test_delivery_failure_is_fail_secure_and_recovers():
    """Active -> Terminated on delivery failure > W_max; back to Active only
    after a new parent-signed heartbeat arrives (Invariant 2)."""
    p, s, net, v, root = world()
    c = root.spawn("c")
    s.run_until(0.5)
    net.partition("c")
    s.run_until(8.5)
    assert c.state() == AgentState.TERMINATED and not c.authenticate(v).ok
    net.partition("c", on=False)
    s.run_until(10.5)                    # next heartbeat at t=10
    assert c.state() == AgentState.ACTIVE and c.authenticate(v).ok


def test_explicit_revocation_sentinel_is_immediate():
    p, s, net, v, root = world()
    c = root.spawn("c")
    g = c.spawn("g")
    s.run_until(1.0)
    root.revoke_explicit()
    assert c.state() == AgentState.TERMINATED and g.state() == AgentState.TERMINATED
    r = c.authenticate(v)
    assert not r.ok and r.reason == Reason.NO_HEARTBEAT


def test_selective_revocation_leaves_siblings():
    p, s, net, v, root = world()
    a, b = root.spawn("a"), root.spawn("b")
    s.run_until(1.0)
    root.revoke_child("a")
    s.run_until(30.0)
    assert not a.authenticate(v).ok and a.state() == AgentState.TERMINATED
    assert b.authenticate(v).ok and b.state() == AgentState.ACTIVE


def test_three_level_cascade_grandchild_denied_within_bound():
    p, s, net, v, root = world()
    c = root.spawn("c")
    g = c.spawn("g")
    s.run_until(10.0)
    assert g.authenticate(v).ok
    root.revoke()
    w = first_denial(g, v, s)
    assert w <= p.zombie_bound() + 0.011


def test_chain_check_catches_compromised_middle_agent():
    """A middle agent that keeps heartbeating after the root is revoked does not
    keep its children alive, because the verifier checks the root's link too."""
    p, s, net, v, root = world()
    c = root.spawn("c")
    g = c.spawn("g")
    s.run_until(1.0)
    root.revoke()
    c.can_emit = lambda now: True      # compromised: ignores its own expiry
    s.run_until(30.0)
    r = g.authenticate(v)
    assert not r.ok and r.reason == Reason.STALE and r.level == 1


def test_verify_chain_off_is_algorithm_3_as_printed():
    p, s, net, v, root = world(verify_chain=False)
    c = root.spawn("c")
    g = c.spawn("g")
    s.run_until(1.0)
    root.revoke()
    c.can_emit = lambda now: True
    s.run_until(30.0)
    assert g.authenticate(v).ok        # only the immediate parent is checked


def test_fifty_children_all_denied():
    p, s, net, v, root = world()
    kids = [root.spawn(f"c{i}") for i in range(50)]
    s.run_until(10.0)
    assert all(k.authenticate(v).ok for k in kids)
    root.revoke()
    s.run_until(10.0 + p.zombie_bound() + 0.01)
    assert not any(k.authenticate(v).ok for k in kids)


def test_lagging_verifier_clock_extends_window_by_epsilon():
    p, s, net, v, root = world(dh=10, w_max=30, offset=-5.0)   # verifier lags 5 s
    c = root.spawn("c")
    s.run_until(100.0)
    root.revoke()
    w = permanent_denial(c, v, s, step=0.05, horizon=60)
    assert w == pytest.approx(45.0, abs=0.06)


def test_lagging_verifier_rejects_fresh_heartbeat_as_future():
    p, s, net, v, root = world(dh=10, w_max=30, offset=-5.0)
    c = root.spawn("c")
    s.run_until(102.0)                   # heartbeat epoch 10; verifier thinks t=97
    r = c.authenticate(v)
    assert not r.ok and r.reason == Reason.FUTURE


def test_leading_verifier_clock_shrinks_window():
    p, s, net, v, root = world(dh=10, w_max=30, offset=+5.0)
    c = root.spawn("c")
    s.run_until(100.0)
    root.revoke()
    w = first_denial(c, v, s, step=0.05)
    assert w == pytest.approx(35.0, abs=0.06)


def test_precompute_buffer_survives_drops():
    p = Params(dh=10, w_max=10)          # max age 1
    s = SimScheduler()
    rng = random.Random(1)
    lossy = {"on": False}

    def factory(src, dst):
        ch = Channel(s, rng=rng)
        return ch

    net = Network(s, factory)
    v = Verifier(p, FuncClock(s.now))
    root = Agent.root("root", p, s, net, [v], buffer_epochs=3)
    c = root.spawn("c")
    s.run_until(5)
    net.partition("c")                    # 2 more epochs of pre-generated heartbeats held
    s.run_until(35)
    assert c.authenticate(v).ok           # epoch 3 heartbeat was pre-delivered at t=20
    s.run_until(55)
    assert not c.authenticate(v).ok


def test_dual_path_delivers_if_either_path_does():
    s = SimScheduler()
    a, b = Channel(s), Channel(s)
    a.partitioned = True
    got = []
    assert DualPath(a, b).deliver(got.append, "hb")
    assert got == ["hb"]


def test_cascade_levels_die_together_with_one_epoch_slack():
    """Regression: with Wmax = dh (max age 1), every level of a 4-level tree must
    be denied at the same epoch boundary after the root is revoked. Middle agents
    must relay fresh ancestor links and must not stop on oracle knowledge."""
    p, s, net, v, root = world(dh=10, w_max=10)
    levels = [[root]]
    for fan in (3, 2, 2):
        levels.append([par.spawn(f"{par.id}.{i}") for par in levels[-1] for i in range(fan)])
    s.run_until(104.0)
    agents = [(d, a) for d, lv in enumerate(levels) if d for a in lv]
    assert all(a.authenticate(v).ok for _, a in agents)
    root.revoke()
    t0, denied = s.now(), {}
    while len(denied) < len(agents):
        s.run_until(s.now() + 0.1)
        for d, a in agents:
            if a.id not in denied and not a.authenticate(v).ok:
                denied[a.id] = (d, s.now() - t0)
    per_level = {d: max(t for dd, t in denied.values() if dd == d) for d in (1, 2, 3)}
    assert all(abs(t - 16.0) < 0.15 for t in per_level.values()), per_level
