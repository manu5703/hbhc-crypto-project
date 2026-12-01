# Implementation decisions

The paper fixes the algorithms, primitives, sizes and parameters, but leaves
many details open. This file lists every choice made here, so you can change
any of them deliberately. "Paper:" says what the paper specifies; "Here:" says
what this implementation does.

## Cryptography and encodings

**D1. Signatures and keys.**
Paper: ECDSA over secp256k1, SHA-256, a 64-byte signature and a 64-byte public key (from the 168-byte heartbeat).
Here:
- Public keys are the uncompressed point without the `0x04` prefix (x‖y).
- Signatures are raw r‖s with RFC 6979 deterministic nonces and low-s normalisation. High-s signatures are rejected on verify.
- σh signs the 32-byte commitment directly as the ECDSA message hash (a prehash).
- σc is ECDSA-SHA256 over proof_data.
- Python (`ecdsa`) and Rust (`k256`) produce identical bytes, checked by `hbhc-vectors`.

**D2. HDDerive.**
Paper: "BIP-32 hardened derivation", HDDerive(cdk_p, id_c).
Here: `I = HMAC-SHA512(chain_code, 0x00 ‖ ser256(k_par) ‖ SHA256(label))`, then `k = I_L + k_par mod n`.
- SHA256(label) replaces BIP-32's 32-bit `ser32(index)`, because IDs are strings and folding them into 31 bits would collide around 10⁴–10⁵ children.
- If I_L ≥ n or k = 0, the derivation is retried with a 4-byte counter appended to the label.

**D3. Heartbeat key.**
Paper: (hsk, hpk) = HDDerive(sk, "heartbeat"), with no chain code given.
Here: chain code = KDF(sk, "heartbeat"), label "heartbeat".
Also: cdk = KDF(sk, "children") = HMAC-SHA256(sk, "children"), as in the paper.

**D4. What "key generation" includes.**
Here it covers the identity key, the heartbeat key and cdk, which is two scalar multiplications.
- The paper's Python timings fit two (key gen ≈ 1.9 × heartbeat gen).
- The paper's Rust timing (0.050 ms ≈ one signature) fits one.
- Our Rust key gen and child derivation are therefore about 2.8× the paper's, while every other Rust row matches.

**D5. Credential.**
Paper: the algorithms read cred.id, cred.pk_c and cred.hb_binding = H(hpk_p ‖ id_c). The paper never says who signs a credential.
Here: the credential is unsigned and has exactly those fields, plus `parent_id` and `depth` as routing metadata, encoded as JSON.
- Credential creation is a single SHA-256 hash, which matches the paper's 0.0003 ms.
- See known gap 1 below.

**D6. Multi-level hierarchies.**
Paper: Algorithm 3 checks one parent. The text says verification is O(d) for depth d and that revoking the root denies grandchildren within the same bound.
Here: parents forward "chain links" (an intermediate agent's credential plus its own parent's heartbeat). The verifier checks freshness, signature and binding at every level up to a registered root.
- `Verifier(verify_chain=False)` gives Algorithm 3 exactly as printed (immediate parent only).
- Honest agents also stop heartbeating their children while they are not Active themselves.

## Verification rules

**D7. Freshness.**
`max_age = round(Wmax/Δh) + grace_epochs`. A proof is rejected if `now_epoch − epoch > max_age`.
- Algorithm 3 has no future-epoch check, but Sections 6.2.6 and 6.2.8 report rejecting future heartbeats. So `reject_future=True` with zero tolerance is the default, and `Params(reject_future=False)` is Algorithm 3 as printed.
- With the future check on, a verifier whose clock lags by ≥ Δh rejects every live proof and accepts proofs only after revocation (see exp08). Table 7 can therefore only have been measured with the check off.
- The sentinel epoch (2⁶⁴−1) is always rejected by the verifier.

**D8. Challenges.**
Paper: "the verifier sends a random challenge c".
Here: 32 random bytes, single-use, valid for 60 s, kept in the verifier's challenge store.

**D9. Sequence-number variant.**
Paper: accept iff s > s_last and s − s_last ≤ k.
Here:
- commitment = H(hpk ‖ s), with s in the epoch field.
- s_last is kept per (parent, child), because a per-parent counter would make siblings reject each other.
- Each heartbeat therefore authorises at most one request per verifier.

**D10. Trust establishment.**
Paper: the verifier caches hpk_p "during an initial trust-establishment phase", without saying how.
Here: `spawn()` calls `verifier.register_key(child_id, child_hpk)`, an out-of-band step. Roots are registered with `root=True`. If no key is cached, verification fails closed (Corollary 1).

## Agents and distribution

**D11. Heartbeat schedule.**
- Parents emit at every epoch boundary (`epoch·Δh + phase`, phase 0 by default).
- A newly spawned child gets the current heartbeat immediately.
- One signature per epoch is shared by every child, because the paper's commitment H(hpk_p ‖ epoch) has no child ID in it.

**D12. Revocation modes.**
- Implicit: `revoke()` stops heartbeats.
- Explicit: `revoke_explicit()` sends a signed sentinel heartbeat to every child, then stops. A child that verifies the sentinel goes to Terminated and forwards its own sentinel to its children (graceful shutdown).
- Selective: `revoke_child(id)` withholds heartbeats from that one child.

**D13. Distribution channels.**
- Every heartbeat is its own message with independent loss.
- "N-epoch buffer" means each push also carries pre-signed heartbeats for the next N epochs.
- Dual-path means two independent lossy channels, with duplicates removed at the receiver.
- Gossip uses a static random overlay where each node forwards to k fixed peers.

**D14. State machine.**
- The Zombie state is defined from an observer's view: an ancestor has been revoked but the agent still holds a fresh heartbeat.
- An agent moves from Terminated back to Active only when a new heartbeat signed by its parent arrives (Invariant 2).

## Measurement definitions

**D15. Zombie window.**
Paper: time from revocation to the first failed authentication.
Here: the same definition, polling every 50 ms in real time or 1 ms in simulation.
- With a lagging verifier we report the time to permanent denial instead, because the first failure under lag is a spurious FUTURE rejection.

**D16. FPRR.**
Here: each child authenticates once per epoch at a random point in the epoch. FPRR = denied attempts / all attempts. The children are spawned at epoch 0, so the first epochs count.
- This cold start is what reproduces the paper's Table 6 numbers (see RESULTS.md).

**D17. HTTP benchmark.**
- `/bench/auth` runs heartbeat generation, proof creation and verification inside every request, as the paper describes.
- Rust uses our ab-style client `hbhc-load`, since `ab` is not always installed. It is run with and without keep-alive; `ab` itself does not use keep-alive by default.

**D18. LLM experiments.**
- The paper gives no Δh or Wmax for these runs. All its reported windows (11.9–16.0 s) lie in (10, 20], which fits Δh = 10 s and Wmax = 10 s with a 20 s bound, so that is the default.
- The default backend is a scripted mock LLM with latency sampled from 1.3–8.9 s, the range the paper reports. An OpenAI-compatible backend (gpt-4o-mini, temperature 0) is included.

**D19. OAuth/JWT and Verifiable Credentials.**
- JWTs use JWS ES256K. The child's key goes in the RFC 7800 `cnf.jwk` claim. `hb_epoch_min` is the epoch at issuance, and `exp` is 24 h.
- The VC uses Data Model 2.0 with `credentialStatus.type = HeartbeatBoundStatus2025` and `credentialSubject.heartbeatBinding`. The heartbeat key is published as `#heartbeat` in the issuer's DID document, and the VC is signed as a JWT.

## Known gaps in the protocol as written

These are not changed here, because the goal is the paper's protocol. `tests/test_known_gaps.py` records gaps 1 and 2 as passing tests; flip them when you add fixes.

1. **Unsigned credentials.** Anyone who sees a fresh heartbeat can make their own key, invent an ID, compute the binding and pass all four checks. (In the JWT integration, the issuer's signature over `cnf` closes this.)
2. **Selective revocation can be bypassed.** Siblings receive the same heartbeat, so a withheld child can use a sibling's copy.
3. **Freshness is one-sided in Algorithm 3.** There is no future check. With a signed subtraction, the sentinel epoch would pass freshness, so it is handled explicitly here.
4. **Multi-level verification is unspecified.** Algorithm 3 as printed lets a compromised middle agent keep its subtree alive. This is handled with chain links (D6).
5. **Wrong assumption cited.** Unforgeability is argued from "ECDSA under CDH", but no such reduction is known. Assume EUF-CMA instead.
6. **Replay protection is not described.** Implemented here as D8.
