"""Credentials (paper Sec. 4.2-4.3).

The algorithms reference exactly three credential fields: id, pk_c and
hb_binding = H(hpk_p || id_c). The paper does not say that anyone signs the
credential, so -- implementing the paper as written -- it is unsigned (D5).
parent_id and depth are routing metadata so the verifier can find the cached
heartbeat key of the right parent; they are not covered by any check other
than the binding.
"""
from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass
from typing import Optional

from .primitives import H, sign_digest, verify_digest


def hb_binding(parent_hpk: bytes, child_id: str) -> bytes:
    return H(parent_hpk, child_id.encode())


@dataclass(frozen=True)
class Credential:
    id: str
    pk: bytes            # child's identity public key (64 B)
    hb_binding: bytes    # H(hpk_parent || id)
    parent_id: Optional[str]
    depth: int
    # Improvements (empty/zero in paper mode, and then left out of the encoding)
    scope: tuple = ()           # Fix 6: actions this agent may take
    expires_at: float = 0.0     # Fix 1: 0 = no expiry
    chain_anchor: bytes = b""   # Fix 3: x_0 of this agent's heartbeat chain
    chain_start: int = 0        # Fix 3: epoch e releases x_(e - chain_start)
    chain_len: int = 0          # Fix 3: T; the chain (and credential) ends after T epochs
    parent_sig: bytes = b""     # Fix 1: parent's signature over signed_part()
    hpk: bytes = b""            # Fix 8: this agent's own heartbeat public key

    def to_json(self) -> dict:
        d = {
            "id": self.id,
            "pk": self.pk.hex(),
            "hb_binding": self.hb_binding.hex(),
            "parent_id": self.parent_id,
            "depth": self.depth,
        }
        if self.scope:
            d["scope"] = list(self.scope)
        if self.expires_at:
            d["expires_at"] = self.expires_at
        if self.chain_anchor:
            d["chain_anchor"] = self.chain_anchor.hex()
            d["chain_start"] = self.chain_start
            d["chain_len"] = self.chain_len
        if self.parent_sig:
            d["parent_sig"] = self.parent_sig.hex()
        if self.hpk:
            d["hpk"] = self.hpk.hex()
        return d

    def signed_part(self) -> bytes:
        """Everything except parent_sig: the bytes the parent signs (Fix 1).

        A fixed binary layout, not JSON, so Python and Rust produce identical
        bytes and no two different credentials can encode the same way: every
        variable-length field is length-prefixed (u32), numbers are fixed-width.
          lp(id) | pk(64) | hb_binding(32) | 0x00 or 0x01 lp(parent_id) | u32 depth
          | u32 n | lp(scope_1..n) | i64 expires_at_us | lp(chain_anchor)
          | i64 chain_start | u64 chain_len
        Fix 8 appends lp(hpk). Such credentials are signed under a different
        domain tag (cred_digest), so a v1 signature never covers a v2 layout.
        """
        def lp(b: bytes) -> bytes:
            return len(b).to_bytes(4, "big") + b

        out = [lp(self.id.encode()), self.pk, self.hb_binding]
        out.append(b"\x00" if self.parent_id is None else b"\x01" + lp(self.parent_id.encode()))
        out.append(self.depth.to_bytes(4, "big"))
        out.append(len(self.scope).to_bytes(4, "big"))
        out.extend(lp(x.encode()) for x in self.scope)
        out.append(int(round(self.expires_at * 1e6)).to_bytes(8, "big", signed=True))
        out.append(lp(self.chain_anchor))
        out.append(self.chain_start.to_bytes(8, "big", signed=True))
        out.append(self.chain_len.to_bytes(8, "big"))
        if self.hpk:
            out.append(lp(self.hpk))
        return b"".join(out)

    @classmethod
    def from_json(cls, d: dict) -> "Credential":
        return cls(
            id=d["id"],
            pk=bytes.fromhex(d["pk"]),
            hb_binding=bytes.fromhex(d["hb_binding"]),
            parent_id=d.get("parent_id"),
            depth=int(d.get("depth", 1)),
            scope=tuple(d.get("scope", ())),
            expires_at=float(d.get("expires_at", 0.0)),
            chain_anchor=bytes.fromhex(d.get("chain_anchor", "")),
            chain_start=int(d.get("chain_start", 0)),
            chain_len=int(d.get("chain_len", 0)),
            parent_sig=bytes.fromhex(d.get("parent_sig", "")),
            hpk=bytes.fromhex(d.get("hpk", "")),
        )

    def encode(self) -> bytes:
        return json.dumps(self.to_json(), sort_keys=True, separators=(",", ":")).encode()


def cred_digest(cred: Credential) -> bytes:
    """Domain-separated digest the parent signs (Fix 1). The tag keeps a
    credential signature from ever verifying as a heartbeat signature.
    Credentials carrying the child's heartbeat key (Fix 8) use their own tag."""
    return H(b"hbhc-cred-v2" if cred.hpk else b"hbhc-cred-v1", cred.signed_part())


def create_credential(child_id: str, child_pk: bytes, parent_hpk: bytes,
                      parent_id: Optional[str], depth: int, parent_keys=None,
                      scope: tuple = (), expires_at: float = 0.0,
                      chain_anchor: bytes = b"", chain_start: int = 0,
                      chain_len: int = 0, child_hpk: bytes = b"") -> Credential:
    """Credential creation (Table 4 row 'Credential creation').

    With parent_keys given (Fix 1) the parent signs the credential with its
    heartbeat key, which every verifier already caches. With child_hpk (Fix 8)
    the parent also certifies the child's heartbeat key, so verifiers learn
    every intermediate key from the chain itself."""
    cred = Credential(id=child_id, pk=child_pk, hb_binding=hb_binding(parent_hpk, child_id),
                      parent_id=parent_id, depth=depth, scope=tuple(scope),
                      expires_at=expires_at, chain_anchor=chain_anchor,
                      chain_start=chain_start, chain_len=chain_len, hpk=child_hpk)
    if parent_keys is not None:
        cred = dataclasses.replace(cred, parent_sig=sign_digest(parent_keys.hsk_obj,
                                                                 cred_digest(cred)))
    return cred


def verify_cred_sig(parent_vk, cred: Credential) -> bool:
    return verify_digest(parent_vk, cred.parent_sig, cred_digest(cred))
