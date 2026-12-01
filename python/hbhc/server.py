"""HTTP verifier service (paper Sec. 6.2.9, Table 11, Python side: FastAPI).

Endpoints
  POST /bench/auth   the paper's benchmark: full flow inside one request
                     (heartbeat generation + proof creation + verification)
  GET  /challenge    issue a fresh verifier challenge
  POST /verify       verify an AuthProof against a challenge
  POST /token        OAuth heartbeat grant (urn:ietf:params:oauth:grant-type:heartbeat)
  GET  /health

Run:  uvicorn hbhc.server:app --port 8000
"""
from __future__ import annotations

import os

from fastapi import FastAPI
from pydantic import BaseModel

from .clock import RealClock
from .credential import create_credential
from .heartbeat import heartbeat_gen
from .integration_oauth import HEARTBEAT_GRANT, ResourceServer, heartbeat_grant, issue_hbhc_token
from .keys import AgentKeys
from .params import Params
from .proof import AuthProof, HeartbeatBundle, auth_proof
from .verifier import Verifier, verify_auth


class VerifyIn(BaseModel):
    challenge: str
    proof: dict


class TokenIn(BaseModel):
    grant_type: str
    token: str
    challenge: str
    proof: dict


def create_app(params: Params | None = None) -> FastAPI:
    params = params or Params(dh=float(os.environ.get("HBHC_DH", 10)),
                              w_max=float(os.environ.get("HBHC_WMAX", 30)))
    clock = RealClock()
    root = AgentKeys.generate()
    child = root.derive_child("bench-child")
    cred = create_credential("bench-child", child.pk, root.hpk, "root", 1)
    verifier = Verifier(params, clock)
    verifier.register_key("root", root.hpk, root=True)
    issuer = AgentKeys.generate()
    rs = ResourceServer(issuer.pk, verifier)
    app = FastAPI(title="HBHC verifier")
    app.state.hbhc = dict(params=params, root=root, child=child, cred=cred, verifier=verifier,
                          issuer=issuer, rs=rs)

    @app.get("/health")
    async def health():
        return {"ok": True, "dh": params.dh, "w_max": params.w_max}

    @app.post("/bench/auth")
    async def bench_auth():
        t = clock.now()
        hb = heartbeat_gen(root, t, params.dh)                         # Algorithm 1
        c = os.urandom(32)
        p = auth_proof(child, cred, HeartbeatBundle(hb), c)            # Algorithm 2
        r = verify_auth(p, root.hpk, c, t, params)                     # Algorithm 3
        return {"ok": r.ok, "reason": r.reason.value}

    @app.get("/challenge")
    async def challenge():
        return {"challenge": verifier.issue_challenge().hex()}

    @app.post("/verify")
    async def verify(body: VerifyIn):
        r = verifier.verify(AuthProof.from_json(body.proof), bytes.fromhex(body.challenge))
        return {"ok": r.ok, "reason": r.reason.value, "level": r.level}

    @app.post("/token")
    async def token(body: TokenIn):
        if body.grant_type != HEARTBEAT_GRANT:
            return {"error": "unsupported_grant_type"}
        new = heartbeat_grant(issuer.sk_obj, rs, body.token, AuthProof.from_json(body.proof),
                              bytes.fromhex(body.challenge), params)
        return {"access_token": new, "token_type": "HBHC"} if new else {"error": "invalid_grant"}

    @app.get("/demo/token")
    async def demo_token():
        """Issue a token for the built-in bench child (for trying /token)."""
        return {"token": issue_hbhc_token(issuer.sk_obj, cred, root.hpk, params, clock.now())}

    return app


app = create_app()
