"""Fix 5: threshold root signing (t-of-n Schnorr, FROST-style).

The root's signing key is split among n operators with Shamir secret sharing
(Lecture 10). Any t of them run a two-round protocol whose output is one
ordinary Schnorr signature under the group public key Y. Fewer than t shares
reveal nothing about the key and cannot produce a valid signature.

Protocol (after RFC 9591, FROST):
  setup    f(x) = s + a_1 x + ... + a_{t-1} x^{t-1};  share s_i = f(i);  Y = s*G
  round 1  each signer i picks nonces (d_i, e_i), publishes D_i = d_i G, E_i = e_i G
  round 2  rho_i = H(i, m, B)   B = all (j, D_j, E_j)
           R = sum(D_j + rho_j E_j);   c = H(R, Y, m)
           z_i = d_i + e_i rho_i + lambda_i s_i c      (lambda_i: Lagrange coefficient)
  output   (R, z = sum z_i);   verify: z G == R + c Y

Simplifications, stated plainly:
  * Key setup uses a trusted dealer that deletes s after splitting. A real
    deployment would use distributed key generation (e.g. Pedersen DKG) so
    the full key never exists anywhere.
  * Hashes are domain-separated SHA-512 reduced mod n, not RFC 9591's
    hash-to-field, so signatures are not interoperable with other FROST
    implementations.
  * Signatures are R (64 B, x||y) || z (32 B) = 96 B.
  * Operators run in one process here; in practice each is a separate machine
    and rounds are network messages.
"""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from typing import Optional

from ecdsa import SECP256k1
from ecdsa.ellipticcurve import INFINITY, PointJacobi

from .primitives import N, random_scalar, ser256

G = SECP256k1.generator
SIG_LEN = 96


# --- encoding helpers --------------------------------------------------------
def point_bytes(P) -> bytes:
    return ser256(P.x()) + ser256(P.y())


def point_from_bytes(b: bytes):
    if len(b) != 64:
        raise ValueError("point must be 64 bytes")
    return PointJacobi.from_bytes(SECP256k1.curve, b"\x04" + b, valid_encodings=["uncompressed"],
                                  order=N)


def h_scalar(tag: bytes, *parts: bytes) -> int:
    h = hashlib.sha512(b"hbhc-frost-v1/" + tag)
    for p in parts:
        h.update(len(p).to_bytes(4, "big"))   # length-prefixed: no ambiguity
        h.update(p)
    return int.from_bytes(h.digest(), "big") % N


def lagrange(i: int, ids: list[int]) -> int:
    num, den = 1, 1
    for j in ids:
        if j != i:
            num = num * j % N
            den = den * (j - i) % N
    return num * pow(den, -1, N) % N


def challenge(R, Y, msg: bytes) -> int:
    return h_scalar(b"chal", point_bytes(R), point_bytes(Y), msg)


# --- verification ----------------------------------------------------------------
def schnorr_verify(Y, msg: bytes, sig: bytes) -> bool:
    if len(sig) != SIG_LEN:
        return False
    try:
        R = point_from_bytes(sig[:64])
    except Exception:
        return False
    z = int.from_bytes(sig[64:], "big")
    if not 0 < z < N:
        return False
    return z * G == R + challenge(R, Y, msg) * Y


@dataclass
class SchnorrVerifyingKey:
    """Drop-in for an ECDSA VerifyingKey in primitives.verify_digest."""
    Y: object
    is_threshold = True

    def verify(self, sig: bytes, digest32: bytes) -> bool:
        return schnorr_verify(self.Y, digest32, sig)


# --- operators and the signing protocol -------------------------------------------
@dataclass
class Operator:
    """One key-share holder (e.g. one security officer's HSM)."""
    index: int
    share: int
    online: bool = True
    _nonces: Optional[tuple[int, int]] = field(default=None, repr=False)

    def round1(self) -> tuple[int, object, object]:
        d, e = random_scalar(), random_scalar()
        self._nonces = (d, e)
        return self.index, d * G, e * G

    def round2(self, msg: bytes, commitments: list, group_pk) -> int:
        if self._nonces is None:
            raise RuntimeError("round 1 not run (or nonces already used)")
        d, e = self._nonces
        self._nonces = None                      # nonces are single-use
        ids = [i for i, _, _ in commitments]
        rho = binding_factors(msg, commitments)
        R = group_commitment(commitments, rho)
        c = challenge(R, group_pk, msg)
        return (d + e * rho[self.index] + lagrange(self.index, ids) * self.share * c) % N


def _encode_commitments(commitments) -> bytes:
    return b"".join(i.to_bytes(4, "big") + point_bytes(D) + point_bytes(E)
                    for i, D, E in sorted(commitments, key=lambda x: x[0]))


def binding_factors(msg: bytes, commitments) -> dict[int, int]:
    B = _encode_commitments(commitments)
    return {i: h_scalar(b"rho", i.to_bytes(4, "big"), msg, B) for i, _, _ in commitments}


def group_commitment(commitments, rho):
    R = INFINITY
    for i, D, E in commitments:
        R = R + D + rho[i] * E
    return R


class ThresholdUnavailable(Exception):
    """Fewer than t operators are online: the root cannot sign (fails safe)."""


@dataclass
class ThresholdRootSigner:
    """Coordinates t-of-n signing. Used as keys.hsk_obj for a threshold root."""
    t: int
    operators: list[Operator]
    group_pk: object
    verification_shares: dict[int, object]
    is_threshold = True

    def sign(self, msg: bytes, signers: Optional[list[int]] = None) -> bytes:
        avail = [o for o in self.operators if o.online and (signers is None or o.index in signers)]
        if len(avail) < self.t:
            raise ThresholdUnavailable(f"{len(avail)} of {self.t} required operators online")
        group = avail[: self.t]
        commitments = [o.round1() for o in group]
        zs = {o.index: o.round2(msg, commitments, self.group_pk) for o in group}
        # Check each partial signature, so a misbehaving operator is identified.
        ids = [i for i, _, _ in commitments]
        rho = binding_factors(msg, commitments)
        R = group_commitment(commitments, rho)
        c = challenge(R, self.group_pk, msg)
        for i, D, E in commitments:
            lhs = zs[i] * G
            rhs = D + rho[i] * E + (lagrange(i, ids) * c % N) * self.verification_shares[i]
            if lhs != rhs:
                raise ValueError(f"operator {i} sent an invalid partial signature")
        z = sum(zs.values()) % N
        return point_bytes(R) + ser256(z)


def deal(t: int, n: int) -> ThresholdRootSigner:
    """Trusted-dealer setup: split a fresh secret into n shares, keep only shares."""
    if not 1 <= t <= n:
        raise ValueError("need 1 <= t <= n")
    coeffs = [random_scalar() for _ in range(t)]          # coeffs[0] = secret s
    def f(x: int) -> int:
        return sum(a * pow(x, k, N) for k, a in enumerate(coeffs)) % N
    ops = [Operator(i, f(i)) for i in range(1, n + 1)]
    Y = coeffs[0] * G
    vshares = {o.index: o.share * G for o in ops}
    coeffs.clear()                                         # the dealer forgets s
    return ThresholdRootSigner(t, ops, Y, vshares)


# --- the root's key object ------------------------------------------------------------
@dataclass
class ThresholdRootKeys:
    """Key object for a root whose heartbeat/credential key is t-of-n.

    Looks like AgentKeys to the rest of the code: hpk is the group public key,
    hsk_obj signs (through the threshold protocol). The root never holds a
    single secret, so it cannot BIP-32-derive children: children get fresh keys.
    """
    signer: ThresholdRootSigner
    scheme = "frost-schnorr"

    @classmethod
    def create(cls, t: int, n: int) -> "ThresholdRootKeys":
        return cls(deal(t, n))

    @property
    def hpk(self) -> bytes:
        return point_bytes(self.signer.group_pk)

    @property
    def pk(self) -> bytes:
        return self.hpk

    @property
    def hsk_obj(self):
        return self.signer

    @property
    def sk_obj(self):
        raise AttributeError("a threshold root has no single identity key")

    def verifying_key(self) -> SchnorrVerifyingKey:
        return SchnorrVerifyingKey(self.signer.group_pk)

    def derive_child(self, child_id: str):
        from .keys import AgentKeys
        return AgentKeys.generate()
