"""Per-agent key hierarchy (paper Sec. 4.2).

  (sk_i, pk_i)    identity key pair; pk_i goes in the credential
  (hsk_i, hpk_i)  = HDDerive(sk_i, "heartbeat")   heartbeat signing only
  cdk_i           = KDF(sk_i, "children")         BIP-32 chain code
  sk_c            = HDDerive(cdk_p, id_c)         child identity key

HDDerive is BIP-32 hardened CKDpriv:
    I    = HMAC-SHA512(chain_code, 0x00 || ser256(k_par) || data)
    k    = parse256(I_L) + k_par  mod n
The paper does not say how a string label/ID becomes BIP-32's 32-bit index.
We put SHA-256(label) in place of ser32(index) (see docs/DECISIONS.md D2).
The paper does not say which chain code HDDerive(sk, "heartbeat") uses; we use
KDF(sk, "heartbeat") (D3).
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

from ecdsa import SigningKey

from .primitives import load_vk, N, H, kdf, pk_bytes, random_scalar, ser256, signing_key

LABEL_HEARTBEAT = b"heartbeat"
LABEL_CHILDREN = b"children"


def hd_derive(chain_code: bytes, k_par: int, label: bytes) -> int:
    """BIP-32-style hardened derivation keyed by an arbitrary label."""
    counter = 0
    while True:
        data = b"\x00" + ser256(k_par) + H(label + (b"" if counter == 0 else counter.to_bytes(4, "big")))
        I = hmac.new(chain_code, data, hashlib.sha512).digest()
        il = int.from_bytes(I[:32], "big")
        k = (il + k_par) % N
        if il < N and k != 0:  # BIP-32 invalid-key rule; probability ~2^-127
            return k
        counter += 1


@dataclass
class AgentKeys:
    sk: int
    hsk: int
    cdk: bytes
    sk_obj: SigningKey = field(repr=False)
    hsk_obj: SigningKey = field(repr=False)
    pk: bytes = b""
    hpk: bytes = b""

    @classmethod
    def from_secret(cls, sk: int) -> "AgentKeys":
        sk_b = ser256(sk)
        hsk = hd_derive(kdf(sk_b, LABEL_HEARTBEAT), sk, LABEL_HEARTBEAT)
        cdk = kdf(sk_b, LABEL_CHILDREN)
        sk_obj = signing_key(sk)
        hsk_obj = signing_key(hsk)
        return cls(sk=sk, hsk=hsk, cdk=cdk, sk_obj=sk_obj, hsk_obj=hsk_obj,
                   pk=pk_bytes(sk_obj), hpk=pk_bytes(hsk_obj))

    @classmethod
    def generate(cls) -> "AgentKeys":
        """Key generation (Table 4 row 'Key generation')."""
        return cls.from_secret(random_scalar())

    scheme = "ecdsa"

    def verifying_key(self):
        """Key that checks this agent's heartbeat (and credential) signatures."""
        return load_vk(self.hpk)

    def derive_child(self, child_id: str) -> "AgentKeys":
        """Child derivation: sk_c = HDDerive(cdk_p, id_c) (Table 4 'Child derivation')."""
        return AgentKeys.from_secret(hd_derive(self.cdk, self.sk, child_id.encode()))
