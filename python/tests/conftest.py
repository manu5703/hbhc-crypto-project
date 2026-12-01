import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest

from hbhc import AgentKeys, Network, Params, SimScheduler, Verifier, Agent
from hbhc.clock import FuncClock


@pytest.fixture(scope="session")
def root_keys():
    return AgentKeys.from_secret(0xA11CE)


@pytest.fixture
def sim():
    """A fresh simulated world: scheduler, network, verifier (Dh=2, Wmax=6)."""
    class World:
        pass
    w = World()
    w.params = Params(dh=2.0, w_max=6.0)
    w.sched = SimScheduler()
    w.net = Network(w.sched)
    w.verifier = Verifier(w.params, FuncClock(w.sched.now))
    w.root = Agent.root("root", w.params, w.sched, w.net, [w.verifier])
    return w
