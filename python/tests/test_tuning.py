"""The tuning model (hbhc/tuning.py): closed forms, limits, and the buffer bound
against the protocol code. The statistical validation is exp12_tuning.py."""
import math
import random

import pytest

from hbhc import Agent, Network, Params, SimScheduler, Verifier
from hbhc.clock import FuncClock
from hbhc.transport import BurstyChannel
from hbhc.tuning import (bandwidth, deny_steady, fprr_from_spawn, min_epochs_iid, p_bb,
                         recommend, zombie_bound)


def test_theorem1_is_the_no_buffer_case():
    p = Params(dh=10, w_max=30)
    assert zombie_bound(p.dh, p.max_age) == p.zombie_bound()


def test_cold_start_formula_matches_exp07_analytic():
    # exp07: FPRR = (1/E) sum_e drop^(min(e, A) + 1)
    for drop in (0.01, 0.1, 0.3):
        ref = sum(drop ** (min(e, 3) + 1) for e in range(100)) / 100
        assert fprr_from_spawn(drop, 3, 100) == pytest.approx(ref)


def test_steady_state_iid_depends_only_on_the_product():
    assert deny_steady(0.1, 3) == pytest.approx(1e-4)
    assert deny_steady(0.1, 1, paths=2) == pytest.approx(deny_steady(0.1, 3))
    assert deny_steady(0.1, 1, buffer=2) == pytest.approx(deny_steady(0.1, 3))


def test_bursty_model_limits():
    # Very short bursts -> independent losses; very long bursts -> one sample decides.
    assert deny_steady(0.1, 3, mean_burst=1e-6, dh=10) == pytest.approx(1e-4, rel=1e-6)
    assert deny_steady(0.1, 3, mean_burst=1e9, dh=10) == pytest.approx(0.1, rel=1e-6)
    assert p_bb(0.1, 10.0, 0.0) == pytest.approx(1.0)
    assert p_bb(0.1, 10.0, 1e9) == pytest.approx(0.1)


def test_bursty_channel_spends_the_right_fraction_of_time_bad():
    s = SimScheduler()
    ch = BurstyChannel(s, 0.2, 5.0, rng=random.Random(3))
    bad = 0
    for i in range(50_000):
        s.run_until(i * 3.0)
        bad += ch.bad_at(s.now())
    assert bad / 50_000 == pytest.approx(0.2, abs=0.01)


def test_min_epochs_and_cheapest_iid_config():
    assert min_epochs_iid(0.1, 1e-4) == 4
    assert min_epochs_iid(0.05, 1e-6) == 5
    best = recommend(0.1, 1e-4, 40.0, paths=(1, 2))[0]
    # k = 4 heartbeats in a 40 s bound: dh = 10 s, W_max = 30 s (the paper's default)
    assert (best.dh, best.max_age, best.paths) == (10.0, 3, 1)
    assert best.bytes_per_s == pytest.approx(bandwidth(10.0))


def test_under_bursts_only_dual_path_meets_the_target():
    rec = recommend(0.1, 1e-4, 40.0, mean_burst=10.0, paths=(1, 2), min_dh=0.5)
    assert rec and all(c.paths == 2 for c in rec)


@pytest.mark.parametrize("buffer", [1, 2, 4])
def test_buffer_extends_the_revocation_window(buffer):
    dh, a = 2.0, 3
    p = Params(dh=dh, w_max=a * dh)
    s = SimScheduler()
    v = Verifier(p, FuncClock(s.now))
    root = Agent.root("root", p, s, Network(s), [v], buffer_epochs=buffer)
    w = root.spawn("w")
    s.run_until(10 * dh + 0.001)
    root.revoke()
    t0 = t = s.now()
    while w.authenticate(v).ok:
        t = round(t + 0.01, 3)
        s.run_until(t)
    assert t - t0 == pytest.approx(zombie_bound(dh, a, buffer=buffer), abs=0.02)
    assert math.isclose(zombie_bound(dh, a, buffer=buffer), p.zombie_bound() + (buffer - 1) * dh)
