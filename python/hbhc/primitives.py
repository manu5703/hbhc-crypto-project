"""Cryptographic primitives (paper Sec. 4.1).

- H        : SHA-256
- KDF      : HMAC-SHA256(key, label)
- Sign     : ECDSA over secp256k1, RFC 6979 deterministic nonces, low-s,
             signatures encoded raw r||s (64 B)
- pk       : uncompressed point without the 0x04 prefix, x||y (64 B)

The 64-byte signature and 64-byte public key sizes come from the paper's
168-byte heartbeat (32 + 64 + 8 + 64). Library: python-ecdsa (as in the paper).
"""
from __future__ import annotations

import hashlib
import hmac
import secrets

from ecdsa import BadSignatureError, SECP256k1, SigningKey, VerifyingKey
from ecdsa.util import sigdecode_string, sigencode_string_canonize

CURVE = SECP256k1
N = SECP256k1.order
PK_LEN = 64
SIG_LEN = 64


def H(*parts: bytes) -> bytes:
    """SHA-256 over the concatenation of parts."""
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def kdf(key: bytes, label: bytes) -> bytes:
    """KDF(k, label) = HMAC-SHA256(k, label)."""
    return hmac.new(key, label, hashlib.sha256).digest()


def ser256(k: int) -> bytes:
    return k.to_bytes(32, "big")


def u64(x: int) -> bytes:
    return x.to_bytes(8, "big")


def random_scalar() -> int:
    return secrets.randbelow(N - 1) + 1


def signing_key(k: int) -> SigningKey:
    return SigningKey.from_secret_exponent(k, curve=CURVE, hashfunc=hashlib.sha256)


def pk_bytes(sk: SigningKey) -> bytes:
    return sk.get_verifying_key().to_string("raw")  # x||y, 64 B


def load_vk(pk: bytes) -> VerifyingKey:
    if len(pk) != PK_LEN:
        raise ValueError("public key must be 64 bytes")
    return VerifyingKey.from_string(pk, curve=CURVE, hashfunc=hashlib.sha256)


def sign_digest(sk: SigningKey, digest32: bytes) -> bytes:
    """Sign a 32-byte value directly as the ECDSA message hash (prehash).
    A threshold root's signer (Fix 5) is dispatched to its own protocol."""
    if getattr(sk, "is_threshold", False):
        return sk.sign(digest32)
    return sk.sign_digest_deterministic(
        digest32, hashfunc=hashlib.sha256, sigencode=sigencode_string_canonize
    )


def sign_msg(sk: SigningKey, msg: bytes) -> bytes:
    """ECDSA-SHA256 over an arbitrary message."""
    return sk.sign_deterministic(
        msg, hashfunc=hashlib.sha256, sigencode=sigencode_string_canonize
    )


def _low_s(sig: bytes) -> bool:
    s = int.from_bytes(sig[32:], "big")
    return 0 < s <= N // 2


def verify_digest(vk: VerifyingKey, sig: bytes, digest32: bytes) -> bool:
    if getattr(vk, "is_threshold", False):          # Fix 5: Schnorr group key
        return vk.verify(sig, digest32)
    if len(sig) != SIG_LEN or not _low_s(sig):
        return False
    try:
        return vk.verify_digest(sig, digest32, sigdecode=sigdecode_string)
    except (BadSignatureError, ValueError, AssertionError):
        return False


def verify_msg(vk: VerifyingKey, sig: bytes, msg: bytes) -> bool:
    if len(sig) != SIG_LEN or not _low_s(sig):
        return False
    try:
        return vk.verify(sig, msg, hashfunc=hashlib.sha256, sigdecode=sigdecode_string)
    except (BadSignatureError, ValueError, AssertionError):
        return False
