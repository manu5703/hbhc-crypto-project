"""Fix 7 (prototype): zero-knowledge chain proofs, driven from Python.

The circuit and prover live in ../zk (circom + snarkjs); this module talks to
zk/zk_service.js over JSON lines. The *verifier policy* is here, in Python:
the challenge is single-use, the proof's epoch must be the verifier's own
epoch, its root must be the trusted root and its action the requested one.
Only then is the Groth16 proof checked.

ZK mode is a separate mode with circuit-friendly keys (EdDSA-Poseidon on
BabyJubJub), not the ECDSA credentials of the other fixes. Build it first:
    zk/setup.sh
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Optional

from .clock import Clock, epoch_of
from .params import Params

ZK_DIR = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "..", "zk"))
PUBLIC = ("rootSx", "rootSy", "nowEpoch", "actionMask", "challenge")


def available() -> bool:
    return (shutil.which("node") is not None
            and os.path.exists(os.path.join(ZK_DIR, "build", "hbhc_d1.vkey.json")))


class ZkService:
    """One long-lived node process (startup and circuit loading happen once)."""

    def __init__(self):
        self._p = subprocess.Popen(["node", os.path.join(ZK_DIR, "zk_service.js")], cwd=ZK_DIR,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, text=True, bufsize=1)
        self._n = 0

    def call(self, cmd: str, **kw):
        self._n += 1
        self._p.stdin.write(json.dumps({"id": self._n, "cmd": cmd, **kw}) + "\n")
        self._p.stdin.flush()
        resp = json.loads(self._p.stdout.readline())
        if not resp["ok"]:
            raise RuntimeError(resp["error"])
        return resp["result"]

    def close(self):
        if self._p.poll() is None:
            self._p.stdin.close()
            self._p.wait(timeout=10)


@dataclass
class ZkTree:
    """A ZK-mode chain root -> ... -> leaf held by the service."""
    svc: ZkService
    handle: int
    root: tuple[str, str]
    depth: int

    @classmethod
    def build(cls, svc: ZkService, scopes: list[int], expires: list[int],
              hb_epochs: list[int]) -> "ZkTree":
        r = svc.call("tree", depth=len(scopes), scopes=scopes, expires=expires, hb_epochs=hb_epochs)
        return cls(svc, r["handle"], (r["root"]["Sx"], r["root"]["Sy"]), len(scopes))

    def heartbeat(self, level: int, epoch: int) -> None:
        self.svc.call("heartbeat", handle=self.handle, level=level, epoch=epoch)

    def prove(self, now_epoch: int, action_mask: int, challenge: int) -> Optional[dict]:
        """None when the chain cannot satisfy the statement (no proof exists)."""
        return self.svc.call("prove", handle=self.handle, now_epoch=now_epoch,
                             action_mask=action_mask, challenge=str(challenge))


@dataclass
class ZkVerifier:
    params: Params
    clock: Clock
    svc: ZkService
    root: tuple[str, str]
    depth: int
    _challenges: set = field(default_factory=set)

    def issue_challenge(self) -> int:
        c = int.from_bytes(secrets.token_bytes(31), "big")     # fits the BN254 field
        self._challenges.add(str(c))
        return c

    def verify(self, bundle: Optional[dict], action_mask: int) -> tuple[bool, str]:
        if bundle is None:
            return False, "no_proof"
        pub = dict(zip(PUBLIC, bundle["publicSignals"]))
        if pub["challenge"] not in self._challenges:
            return False, "unknown_or_used_challenge"
        self._challenges.discard(pub["challenge"])
        if (pub["rootSx"], pub["rootSy"]) != self.root:
            return False, "wrong_root"
        if pub["nowEpoch"] != str(epoch_of(self.clock.now(), self.params.dh)):
            return False, "wrong_epoch"
        if pub["actionMask"] != str(action_mask):
            return False, "wrong_action"
        ok = self.svc.call("verify", depth=self.depth, proof=bundle["proof"],
                           public_signals=bundle["publicSignals"])
        return (True, "ok") if ok else (False, "invalid_proof")
