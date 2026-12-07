"""OAuth 2.0 / JWT integration (paper Sec. 4, 'Ecosystem compatibility', R6).

The paper adds three JWT claims:
    hb_binding    H(hpk_parent || sub), base64url
    hpk_parent    the parent's heartbeat public key, base64url (64 B x||y)
    hb_epoch_min  heartbeats with an older epoch are not accepted for this token
The token's exp can be long (the paper's example is 24 h) because heartbeat
freshness controls effective expiry. A new grant type,
    urn:ietf:params:oauth:grant-type:heartbeat
lets a connected agent refresh its token by presenting a heartbeat proof.
Resource servers run standard JWT checks, then HBHC verification.

The child's public key travels in the RFC 7800 'cnf' claim as a JWK so the
resource server can check sigma_c. JWS algorithm: ES256K (RFC 8812).
"""
from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from typing import Optional

from .clock import Clock, epoch_of
from .credential import Credential, hb_binding
from .params import Params
from .primitives import load_vk, sign_msg, verify_msg
from .proof import AuthProof
from .verifier import Reason, Verifier, VerifyResult

HEARTBEAT_GRANT = "urn:ietf:params:oauth:grant-type:heartbeat"


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwk_secp256k1(pk: bytes) -> dict:
    return {"kty": "EC", "crv": "secp256k1", "x": b64u(pk[:32]), "y": b64u(pk[32:])}


def pk_from_jwk(jwk: dict) -> bytes:
    if jwk.get("kty") != "EC" or jwk.get("crv") != "secp256k1":
        raise ValueError("unsupported JWK")
    return unb64u(jwk["x"]) + unb64u(jwk["y"])


def jws_sign(payload: dict, issuer_sk, kid: str = "issuer") -> str:
    header = {"alg": "ES256K", "typ": "JWT", "kid": kid}
    signing_input = (b64u(json.dumps(header, separators=(",", ":")).encode()) + "." +
                     b64u(json.dumps(payload, separators=(",", ":")).encode()))
    return signing_input + "." + b64u(sign_msg(issuer_sk, signing_input.encode()))


def jws_verify(token: str, issuer_pk: bytes) -> Optional[dict]:
    try:
        h, p, s = token.split(".")
        if json.loads(unb64u(h)).get("alg") != "ES256K":
            return None
        if not verify_msg(load_vk(issuer_pk), unb64u(s), f"{h}.{p}".encode()):
            return None
        return json.loads(unb64u(p))
    except Exception:
        return None


def issue_hbhc_token(issuer_sk, cred: Credential, parent_hpk: bytes, params: Params,
                     now: float, audience: str = "resource-server", issuer: str = "hbhc-as",
                     lifetime: float = 24 * 3600, scope: str = "tools") -> str:
    claims = {
        "iss": issuer, "sub": cred.id, "aud": audience, "scope": scope,
        "iat": int(now), "exp": int(now + lifetime),
        "cnf": {"jwk": jwk_secp256k1(cred.pk)},
        "parent": cred.parent_id, "depth": cred.depth,
        "hb_binding": b64u(cred.hb_binding),
        "hpk_parent": b64u(parent_hpk),
        "hb_epoch_min": epoch_of(now, params.dh),
    }
    # Improvements: carry the signed-credential fields (Fixes 1, 3, 6) so the
    # resource server rebuilds exactly the credential the parent signed.
    ext = {k: v for k, v in cred.to_json().items()
           if k in ("scope", "expires_at", "parent_sig", "chain_anchor", "chain_start",
                    "chain_len", "hpk")}
    if ext:
        claims["hbhc_ext"] = ext
        if cred.scope:
            claims["scope"] = " ".join(cred.scope)
    return jws_sign(claims, issuer_sk)


def credential_from_claims(claims: dict) -> Credential:
    base = {"id": claims["sub"], "pk": pk_from_jwk(claims["cnf"]["jwk"]).hex(),
            "hb_binding": unb64u(claims["hb_binding"]).hex(),
            "parent_id": claims.get("parent"), "depth": int(claims.get("depth", 1))}
    base.update(claims.get("hbhc_ext", {}))
    return Credential.from_json(base)


@dataclass
class ResourceServer:
    """Standard JWT checks, then HBHC verification."""
    issuer_pk: bytes
    verifier: Verifier
    audience: str = "resource-server"

    def authorize(self, token: str, proof: AuthProof, challenge: bytes,
                  action: Optional[str] = None) -> VerifyResult:
        claims = jws_verify(token, self.issuer_pk)
        now = self.verifier.clock.now()
        if claims is None or claims.get("aud") != self.audience or claims.get("exp", 0) < now:
            return VerifyResult(False, Reason.MALFORMED)
        cred = credential_from_claims(claims)
        if cred.hb_binding != hb_binding(unb64u(claims["hpk_parent"]), cred.id):
            return VerifyResult(False, Reason.BAD_BINDING)
        if proof.epoch < int(claims["hb_epoch_min"]):
            return VerifyResult(False, Reason.STALE)
        # The token, not the client, supplies the credential the proof is checked against.
        bound = AuthProof(cred=cred, epoch=proof.epoch, hb_sig=proof.hb_sig,
                          child_sig=proof.child_sig, ancestors=proof.ancestors,
                          action=proof.action, audience=proof.audience)
        return self.verifier.verify(bound, challenge, action)


def heartbeat_grant(issuer_sk, rs: ResourceServer, token: str, proof: AuthProof,
                    challenge: bytes, params: Params) -> Optional[str]:
    """Token endpoint for grant_type=urn:ietf:params:oauth:grant-type:heartbeat.
    A connected agent with a fresh heartbeat proof gets a refreshed token."""
    if not rs.authorize(token, proof, challenge).ok:
        return None
    claims = jws_verify(token, rs.issuer_pk)
    cred = credential_from_claims(claims)
    return issue_hbhc_token(issuer_sk, cred, unb64u(claims["hpk_parent"]), params,
                            now=rs.verifier.clock.now(), audience=claims["aud"],
                            issuer=claims["iss"], scope=claims.get("scope", "tools"))
