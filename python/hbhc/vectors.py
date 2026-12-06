"""Deterministic test vectors so other implementations (rust/) can check they
are byte-for-byte compatible. Run: python -m hbhc.vectors > vectors.json"""
from __future__ import annotations

import json
import sys

from .credential import create_credential
from .heartbeat import heartbeat_for_epoch
from .keys import AgentKeys
from .params import EPOCH_SENTINEL
from .primitives import ser256
from .proof import HeartbeatBundle, auth_proof, proof_data


def make_vectors() -> dict:
    root = AgentKeys.from_secret(int.from_bytes(bytes(range(1, 33)), "big"))
    out = {
        "root": {
            "sk": ser256(root.sk).hex(), "pk": root.pk.hex(),
            "hsk": ser256(root.hsk).hex(), "hpk": root.hpk.hex(), "cdk": root.cdk.hex(),
        },
        "children": [],
        "heartbeats": [],
        "proofs": [],
    }
    for cid in ["worker-1", "worker-2", "coordinator-A", "Ω-unicode"]:
        ck = root.derive_child(cid)
        cred = create_credential(cid, ck.pk, root.hpk, "root", 1)
        out["children"].append({
            "id": cid, "sk": ser256(ck.sk).hex(), "pk": ck.pk.hex(),
            "hsk": ser256(ck.hsk).hex(), "hpk": ck.hpk.hex(), "cdk": ck.cdk.hex(),
            "hb_binding": cred.hb_binding.hex(),
        })
    for epoch in [0, 1, 177_000_000, EPOCH_SENTINEL]:
        hb = heartbeat_for_epoch(root, epoch)
        out["heartbeats"].append({"epoch": epoch, "commitment": hb.commitment.hex(),
                                  "sig": hb.sig.hex(), "encoded": hb.encode().hex()})
    ck = root.derive_child("worker-1")
    cred = create_credential("worker-1", ck.pk, root.hpk, "root", 1)
    for i, epoch in enumerate([5, 177_000_000]):
        challenge = bytes([0xC0 + i]) * 32
        hb = heartbeat_for_epoch(root, epoch)
        pr = auth_proof(ck, cred, HeartbeatBundle(hb), challenge)
        out["proofs"].append({"child": "worker-1", "epoch": epoch, "challenge": challenge.hex(),
                              "proof_data": proof_data(challenge, epoch, hb.sig).hex(),
                              "hb_sig": pr.hb_sig.hex(), "child_sig": pr.child_sig.hex()})
    out["fixed"] = fixed_vectors(root)
    out["v2"] = v2_vectors(root)
    return out


def v2_vectors(root: AgentKeys) -> dict:
    """Vectors for HBHC-v2: a credential carrying the child's hpk (Fix 8) and a
    proof bound to an audience and a channel (Fix 9)."""
    from .credential import cred_digest
    from .proof import proof_data as pd
    from .proof import audience_digest
    ck = root.derive_child("worker-1")
    cred = create_credential("worker-1", ck.pk, root.hpk, "root", 1, parent_keys=root,
                             scope=("pay",), child_hpk=ck.hpk)
    hb = heartbeat_for_epoch(root, 5, "worker-1")
    ch = bytes([0xE0]) * 32
    cb = bytes([0x7B]) * 32
    pr = auth_proof(ck, cred, HeartbeatBundle(hb), ch, "pay", "https://bank.example", cb)
    return {"credential": {"json": cred.to_json(), "signed_part": cred.signed_part().hex(),
                           "digest": cred_digest(cred).hex(), "parent_sig": cred.parent_sig.hex()},
            "proof": {"epoch": 5, "challenge": ch.hex(), "action": "pay",
                      "audience": "https://bank.example", "channel_binding": cb.hex(),
                      "audience_digest": audience_digest("https://bank.example", cb).hex(),
                      "proof_data": pd(ch, 5, hb.sig, "pay", "https://bank.example", cb).hex(),
                      "child_sig": pr.child_sig.hex(), "json": pr.to_json()}}


def fixed_vectors(root: AgentKeys) -> dict:
    """Vectors for the improvements (Fixes 1, 2, 3, 5, 6)."""
    from .credential import cred_digest
    from .hashchain import HashChain
    from .heartbeat import commitment_of
    from .threshold import challenge, deal, point_bytes, point_from_bytes
    f: dict = {}
    ck = root.derive_child("worker-1")
    cred = create_credential("worker-1", ck.pk, root.hpk, "root", 1, parent_keys=root,
                             scope=("read:files", "send:email"), expires_at=1_700_000_123.25,
                             chain_anchor=bytes(range(32)), chain_start=-1, chain_len=360)
    f["credential"] = {"json": cred.to_json(), "signed_part": cred.signed_part().hex(),
                       "digest": cred_digest(cred).hex(), "parent_sig": cred.parent_sig.hex()}
    f["per_child"] = []
    for cid, e in [("worker-1", 5), ("Ω-unicode", 177_000_000)]:
        hb = heartbeat_for_epoch(root, e, cid)
        f["per_child"].append({"child": cid, "epoch": e,
                               "commitment": commitment_of(root.hpk, e, cid).hex(),
                               "sig": hb.sig.hex()})
    hb = heartbeat_for_epoch(root, 5, "worker-1")
    challenge_b = bytes([0xD0]) * 32
    pr = auth_proof(ck, cred, HeartbeatBundle(hb), challenge_b, "read:files")
    f["proof_action"] = {"epoch": 5, "challenge": challenge_b.hex(), "action": "read:files",
                         "proof_data": proof_data(challenge_b, 5, hb.sig, "read:files").hex(),
                         "child_sig": pr.child_sig.hex()}
    chain = HashChain("worker-1", 20, bytes([0xAB]) * 32)
    f["hash_chain"] = {"child": "worker-1", "length": 20, "seed": chain.seed.hex(),
                       "anchor": chain.anchor.hex(),
                       "values": {str(i): chain.value_at(i).hex() for i in (1, 2, 7, 20)}}
    signer = deal(2, 3)
    msg = bytes([0x5A]) * 32
    sig = signer.sign(msg)
    R = point_from_bytes(sig[:64])
    f["threshold"] = {"t": 2, "n": 3, "group_pk": point_bytes(signer.group_pk).hex(),
                      "msg": msg.hex(), "sig": sig.hex(),
                      "challenge": "%064x" % challenge(R, signer.group_pk, msg)}
    return f


if __name__ == "__main__":
    json.dump(make_vectors(), sys.stdout, indent=2, ensure_ascii=False)
    print()
