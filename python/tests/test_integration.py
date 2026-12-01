from fastapi.testclient import TestClient

from hbhc import (AgentKeys, HeartbeatBundle, ManualClock, Params, Reason, Verifier,
                  auth_proof, create_credential, heartbeat_for_epoch)
from hbhc.integration_oauth import (HEARTBEAT_GRANT, ResourceServer, heartbeat_grant,
                                    issue_hbhc_token, jws_verify)
from hbhc.integration_vc import build_vc, did_document, sign_vc, verify_vc_status

P = Params(dh=10, w_max=30)


def parties():
    root = AgentKeys.from_secret(11)
    ck = root.derive_child("w")
    cred = create_credential("w", ck.pk, root.hpk, "root", 1)
    issuer = AgentKeys.from_secret(22)
    clock = ManualClock(1000.0)
    v = Verifier(P, clock)
    v.register_key("root", root.hpk, root=True)
    return root, ck, cred, issuer, clock, v


def test_jwt_claims_and_resource_server():
    root, ck, cred, issuer, clock, v = parties()
    tok = issue_hbhc_token(issuer.sk_obj, cred, root.hpk, P, now=1000.0)
    claims = jws_verify(tok, issuer.pk)
    assert {"hb_binding", "hpk_parent", "hb_epoch_min"} <= set(claims)
    assert claims["exp"] - claims["iat"] == 24 * 3600
    rs = ResourceServer(issuer.pk, v)
    c = v.issue_challenge()
    p = auth_proof(ck, cred, HeartbeatBundle(heartbeat_for_epoch(root, 100)), c)
    assert rs.authorize(tok, p, c).ok
    clock.set(1050.0)                                   # heartbeat too old, token still valid
    c = v.issue_challenge()
    p = auth_proof(ck, cred, HeartbeatBundle(heartbeat_for_epoch(root, 100)), c)
    assert rs.authorize(tok, p, c).reason == Reason.STALE


def test_jwt_tampering_and_epoch_min():
    root, ck, cred, issuer, clock, v = parties()
    tok = issue_hbhc_token(issuer.sk_obj, cred, root.hpk, P, now=1000.0)
    rs = ResourceServer(issuer.pk, v)
    c = v.issue_challenge()
    old = auth_proof(ck, cred, HeartbeatBundle(heartbeat_for_epoch(root, 99)), c)
    assert rs.authorize(tok, old, c).reason == Reason.STALE          # < hb_epoch_min
    h, pl, s = tok.split(".")
    assert jws_verify(h + "." + pl + "x." + s, issuer.pk) is None


def test_heartbeat_grant_refreshes_token():
    root, ck, cred, issuer, clock, v = parties()
    tok = issue_hbhc_token(issuer.sk_obj, cred, root.hpk, P, now=1000.0)
    rs = ResourceServer(issuer.pk, v)
    clock.set(2000.0)
    c = v.issue_challenge()
    p = auth_proof(ck, cred, HeartbeatBundle(heartbeat_for_epoch(root, 200)), c)
    new = heartbeat_grant(issuer.sk_obj, rs, tok, p, c, P)
    assert new and jws_verify(new, issuer.pk)["hb_epoch_min"] == 200


def test_vc_status_check():
    root, ck, cred, issuer, clock, v = parties()
    did = "did:example:orchestrator"
    doc = did_document(did, root.pk, root.hpk)
    vc_jwt = sign_vc(build_vc(cred, did, "did:example:w", P), root.sk_obj)
    c = v.issue_challenge()
    p = auth_proof(ck, cred, HeartbeatBundle(heartbeat_for_epoch(root, 100)), c)
    assert verify_vc_status(vc_jwt, root.pk, doc, p, c, v, "root").ok


def test_http_endpoints():
    from hbhc.server import create_app
    app = create_app(Params(dh=10, w_max=30))
    st = app.state.hbhc
    client = TestClient(app)
    assert client.post("/bench/auth").json()["ok"]
    c = client.get("/challenge").json()["challenge"]
    import time
    hb = heartbeat_for_epoch(st["root"], int(time.time() // 10))
    p = auth_proof(st["child"], st["cred"], HeartbeatBundle(hb), bytes.fromhex(c))
    assert client.post("/verify", json={"challenge": c, "proof": p.to_json()}).json()["ok"]
    tok = client.get("/demo/token").json()["token"]
    c = client.get("/challenge").json()["challenge"]
    p = auth_proof(st["child"], st["cred"], HeartbeatBundle(hb), bytes.fromhex(c))
    r = client.post("/token", json={"grant_type": HEARTBEAT_GRANT, "token": tok,
                                    "challenge": c, "proof": p.to_json()}).json()
    assert r.get("access_token")
