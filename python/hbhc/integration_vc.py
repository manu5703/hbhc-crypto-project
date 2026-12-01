"""W3C Verifiable Credentials Data Model 2.0 integration (paper Sec. 4, R6).

The paper specifies:
  - a custom credentialStatus type  HeartbeatBoundStatus2025
  - a heartbeatBinding property on the credential subject
  - the parent's heartbeat public key published in the issuer's DID document
Everything else (contexts, DID method, proof format) is our choice; we sign
the VC as a VC-JOSE/JWT with ES256K.
"""
from __future__ import annotations

from datetime import datetime, timezone

from .credential import Credential
from .integration_oauth import b64u, jwk_secp256k1, jws_sign, jws_verify, pk_from_jwk, unb64u
from .params import Params
from .proof import AuthProof
from .verifier import Reason, Verifier, VerifyResult

STATUS_TYPE = "HeartbeatBoundStatus2025"


def did_document(did: str, identity_pk: bytes, heartbeat_pk: bytes) -> dict:
    return {
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"],
        "id": did,
        "verificationMethod": [
            {"id": f"{did}#identity", "type": "JsonWebKey2020", "controller": did,
             "publicKeyJwk": jwk_secp256k1(identity_pk)},
            {"id": f"{did}#heartbeat", "type": "JsonWebKey2020", "controller": did,
             "publicKeyJwk": jwk_secp256k1(heartbeat_pk)},
        ],
        "assertionMethod": [f"{did}#identity"],
    }


def build_vc(cred: Credential, issuer_did: str, subject_did: str, params: Params,
             issued: datetime | None = None) -> dict:
    issued = issued or datetime.now(timezone.utc)
    return {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential", "AgentDelegationCredential"],
        "issuer": issuer_did,
        "validFrom": issued.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "credentialSubject": {
            "id": subject_did,
            "agentId": cred.id,
            "publicKeyJwk": jwk_secp256k1(cred.pk),
            "heartbeatBinding": b64u(cred.hb_binding),
        },
        "credentialStatus": {
            "id": f"{issuer_did}#heartbeat",
            "type": STATUS_TYPE,
            "heartbeatKey": f"{issuer_did}#heartbeat",
            "heartbeatInterval": params.dh,
            "maxHeartbeatAge": params.w_max,
        },
    }


def sign_vc(vc: dict, issuer_sk) -> str:
    return jws_sign({"vc": vc, "iss": vc["issuer"], "sub": vc["credentialSubject"]["id"]},
                    issuer_sk, kid=f"{vc['issuer']}#identity")


def verify_vc_status(vc_jwt: str, issuer_identity_pk: bytes, did_doc: dict,
                     proof: AuthProof, challenge: bytes, verifier: Verifier,
                     parent_id: str) -> VerifyResult:
    """Resolve the heartbeat key from the issuer DID document, then run HBHC."""
    payload = jws_verify(vc_jwt, issuer_identity_pk)
    if payload is None:
        return VerifyResult(False, Reason.MALFORMED)
    vc = payload["vc"]
    st = vc.get("credentialStatus", {})
    if st.get("type") != STATUS_TYPE:
        return VerifyResult(False, Reason.MALFORMED)
    methods = {m["id"]: m for m in did_doc["verificationMethod"]}
    hpk = pk_from_jwk(methods[st["heartbeatKey"]]["publicKeyJwk"])
    if not verifier.has_key(parent_id):
        verifier.register_key(parent_id, hpk, root=True)   # trust from the DID doc
    subj = vc["credentialSubject"]
    cred = Credential(id=subj["agentId"], pk=pk_from_jwk(subj["publicKeyJwk"]),
                      hb_binding=unb64u(subj["heartbeatBinding"]), parent_id=parent_id, depth=1)
    bound = AuthProof(cred=cred, epoch=proof.epoch, hb_sig=proof.hb_sig,
                      child_sig=proof.child_sig, ancestors=proof.ancestors)
    return verifier.verify(bound, challenge)
