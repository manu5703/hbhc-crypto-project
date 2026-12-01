"""Primitives, keys, heartbeat format, credentials."""
import hashlib

from hbhc import (EPOCH_SENTINEL, HEARTBEAT_LEN, AgentKeys, Heartbeat, create_credential,
                  hb_binding, heartbeat_for_epoch, heartbeat_gen, precompute_heartbeats,
                  sentinel_heartbeat)
from hbhc.heartbeat import commitment_of, verify_heartbeat_sig
from hbhc.primitives import N, load_vk, sign_msg, verify_msg


def test_key_sizes_and_separation(root_keys):
    k = root_keys
    assert len(k.pk) == 64 and len(k.hpk) == 64 and len(k.cdk) == 32
    assert k.pk != k.hpk, "heartbeat key must be separate from identity key"
    assert 0 < k.sk < N and 0 < k.hsk < N and k.sk != k.hsk


def test_derivation_deterministic_and_distinct(root_keys):
    a1, a2, b = root_keys.derive_child("a"), root_keys.derive_child("a"), root_keys.derive_child("b")
    assert a1.sk == a2.sk and a1.pk == a2.pk
    assert a1.sk != b.sk and a1.pk != b.pk
    other_root = AgentKeys.from_secret(0xB0B)
    assert other_root.derive_child("a").sk != a1.sk


def test_heartbeat_is_168_bytes_and_roundtrips(root_keys):
    hb = heartbeat_gen(root_keys, t=1234.5, dh=10)
    assert hb.epoch == 123
    assert HEARTBEAT_LEN == 168 and len(hb.encode()) == 168
    assert Heartbeat.decode(hb.encode()) == hb
    assert hb.commitment == hashlib.sha256(root_keys.hpk + (123).to_bytes(8, "big")).digest()


def test_heartbeat_signature(root_keys):
    hb = heartbeat_for_epoch(root_keys, 7)
    vk = load_vk(root_keys.hpk)
    assert verify_heartbeat_sig(vk, root_keys.hpk, 7, hb.sig)
    assert not verify_heartbeat_sig(vk, root_keys.hpk, 8, hb.sig), "epoch is bound"
    other = AgentKeys.from_secret(99)
    assert not verify_heartbeat_sig(load_vk(other.hpk), other.hpk, 7, hb.sig)
    assert not verify_heartbeat_sig(load_vk(root_keys.pk), root_keys.hpk, 7, hb.sig), \
        "identity key must not verify heartbeats"


def test_high_s_signatures_rejected(root_keys):
    sig = sign_msg(root_keys.sk_obj, b"m")
    r, s = sig[:32], int.from_bytes(sig[32:], "big")
    assert s <= N // 2
    high = r + (N - s).to_bytes(32, "big")
    vk = load_vk(root_keys.pk)
    assert verify_msg(vk, sig, b"m") and not verify_msg(vk, high, b"m")


def test_sentinel_and_precompute(root_keys):
    s = sentinel_heartbeat(root_keys)
    assert s.epoch == EPOCH_SENTINEL and s.is_sentinel
    assert s.commitment == commitment_of(root_keys.hpk, 2**64 - 1)
    hbs = precompute_heartbeats(root_keys, 10, 3)
    assert [h.epoch for h in hbs] == [10, 11, 12]


def test_credential_binding(root_keys):
    ck = root_keys.derive_child("w")
    cred = create_credential("w", ck.pk, root_keys.hpk, "root", 1)
    assert cred.hb_binding == hashlib.sha256(root_keys.hpk + b"w").digest()
    assert cred.hb_binding == hb_binding(root_keys.hpk, "w")
    assert cred.hb_binding != hb_binding(AgentKeys.from_secret(5).hpk, "w")
