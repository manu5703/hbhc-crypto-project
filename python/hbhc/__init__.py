"""HBHC: Heartbeat-Bound Hierarchical Credentials (Deochake, arXiv 2605.20704).

Reference implementation of the protocol as described in the paper.
"""
from .params import EPOCH_SENTINEL, PAPER_DEFAULT, Params
from .clock import ManualClock, RealClock, SkewedClock, epoch_of
from .keys import AgentKeys, hd_derive
from .heartbeat import (HEARTBEAT_LEN, Heartbeat, heartbeat_for_epoch, heartbeat_gen,
                        precompute_heartbeats, sentinel_heartbeat)
from .credential import Credential, create_credential, hb_binding
from .proof import AuthProof, ChainLink, HeartbeatBundle, auth_proof
from .verifier import Reason, TrustConflict, Verifier, VerifyResult, verify_auth
from .agent import Agent, AgentState
from .scheduler import AsyncioScheduler, SimScheduler
from .transport import Channel, DualPath, Network

__all__ = [n for n in dir() if not n.startswith("_")]
__version__ = "1.0.0"
