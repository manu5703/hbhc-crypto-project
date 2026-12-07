# HBHC improvements (Fixes 1–7)

All fixes are implemented in Python (`python/hbhc/`) and Rust (`rust/src/lib.rs`)
behind switches in `Params`. Every switch is off by default, which is the paper's
protocol: the original 52 Python tests still pass and the original test vectors
are unchanged.

| Switch (`Params`) | Fix | What it changes |
| --- | --- | --- |
| `signed_creds=True` | 1 | Parent signs each child's credential; scope, expiry and chain anchor are covered |
| `per_child_hb=True` | 2 | Heartbeat commitment is `H(hpk ‖ H(child_id) ‖ epoch)` |
| `hb_scheme="hashchain"` (needs Fix 1) | 3 | Per-child hash chain; a 40 B chain value per epoch instead of a 168 B signed heartbeat |
| `replay_memory=True` | 4 | Verifier remembers signed sentinels and its clock's high-water mark |
| `AuthenticatedClock` (`trusted_time.py`) | 4 | Verifier time from a majority of signed time sources; fails closed otherwise |
| `Agent.threshold_root(t, n)` / `HbKey::Schnorr` | 5 | Root key split t-of-n; root signs with a two-round threshold Schnorr protocol |
| `bind_action=True` (needs Fix 1) | 6 | Signed scopes; proof signs `H(action)`; a child's scope must lie within its parent's |

Three attacks still work with Fixes 1–7 on (agent-ID collision, relayed
proofs, parents signing as children). Fixes 8–10 stop them; they are in
[`HBHC_V2.md`](HBHC_V2.md), together with the ProVerif model.

Fix 7 (zero-knowledge chain proof) is a working prototype in `zk/`, as a
separate mode with circuit-friendly keys; see the Fix 7 section below.

## Files

| File | Fixes |
| --- | --- |
| `python/hbhc/params.py` | switches, `per_child` |
| `python/hbhc/credential.py` | 1, 3, 6: fields, `signed_part()` (fixed binary layout), `cred_digest`, `verify_cred_sig` |
| `python/hbhc/heartbeat.py` | 2: `child_id` in the commitment |
| `python/hbhc/hashchain.py` | 3: `HashChain`, `ChainHeartbeat`, verification |
| `python/hbhc/threshold.py` | 5: Shamir dealer, FROST-style signing, `ThresholdRootKeys` |
| `python/hbhc/trusted_time.py` | 4: `TimeServer`, `AuthenticatedClock` |
| `python/hbhc/proof.py` | 6: action in `proof_data` and `AuthProof` |
| `python/hbhc/verifier.py` | all checks, new reasons, credential and chain caches |
| `python/hbhc/agent.py` | agents issue signed creds, per-child heartbeats, chains; threshold root |
| `python/hbhc/integration_oauth.py` | tokens carry the signed-credential fields; `authorize(..., action)` |
| `python/tests/test_fixes.py` | 21 tests: each attack fails with its fix on; honest trees still work |
| `python/examples/attacks_demo.py` | every attack before and after |
| `rust/src/lib.rs` | same switches and checks; `threshold` module; 6 new tests |
| `rust/src/bin/vectors.rs` | 23 new Python ↔ Rust checks (73 in total) |
| `rust/src/bin/bench.rs` | improvement rows (below) |

## Attacks, before and after

From `python examples/attacks_demo.py` (output in `results/attacks_demo_output.txt`).

| # | Attack | Paper | With fix |
| --- | --- | --- | --- |
| 1 | Outsider mints a credential from a sniffed heartbeat | accepted | `bad_credential_signature` |
| 2 | Cut-off child uses a sibling's heartbeat | accepted | `bad_heartbeat_signature` |
| 3 | Child ignores an explicit revocation | accepted 7.5 s | `revocation_sentinel` after 0.1 s |
| 4 | Verifier clock wound back after a denial | accepted | `clock_rollback` |
| 4b | Spoofed time-server reply to a fresh verifier | accepted | reply rejected; `stale_heartbeat` |
| 5 | Out-of-scope action; parent over-grants | accepted | `action_out_of_scope`, `scope_escalation` |
| 6 | Root key stolen; backdoor agent minted | accepted | one share is useless: `bad_credential_signature` |
| 7 | Next hash-chain value forged | — | `bad_chain_value` |

## Cost (Rust, k256, 1000 iterations; `results/rust_bench_fixes.json`)

Measured on the development VM; rerun `hbhc-bench` on your machine for the paper.

| Operation | mean ms |
| --- | --- |
| Signed credential creation (Fix 1) | 0.035 |
| Credential signature check, first time only (Fix 1) | 0.067 |
| Per-child heartbeat generation / verification (Fix 2) | 0.035 / 0.065 |
| Hash-chain value release (Fix 3) | 0.0008 |
| Hash-chain value check, cached / cold (5 hashes) (Fix 3) | 0.0001 / 0.0004 |
| Threshold signing 2-of-3 / 3-of-5, in one process (Fix 5) | 0.50 / 0.75 |
| Schnorr group-key verification (Fix 5) | 0.083 |

Full verification, proofs prepared in advance, caches warm:

| Mode | depth 1 | depth 3 |
| --- | --- | --- |
| Paper | 0.133 | 0.270 |
| Fixes 1, 2, 4, 6 (ECDSA heartbeats) | 0.133 | 0.266 |
| Fixes 1, 3, 4, 6 (hash chains) | 0.069 | 0.076 |
| Fixes 1, 3, 4, 5, 6 (threshold root + hash chains) | 0.069 | 0.077 |

With hash chains, verification cost no longer grows with depth: each level costs
one hash, and what remains is the leaf's own ECDSA proof signature.

## Simplifications and limits

- **Fix 1** signs with the parent's heartbeat key, with the `hbhc-cred-v1` label
  for domain separation. Verified credentials are cached, so the signature is
  checked once per credential.
- **Fix 2** makes the parent sign one heartbeat per child per epoch; Fix 3 removes that cost.
- **Fix 3** expiry bounds an *existing* credential's life to T epochs. It does not
  protect against a stolen parent key, which can sign new credentials.
- **Fix 4** time sources are a simplified Roughtime-style model (ECDSA, nonce,
  majority, median). A deployment should use a real Roughtime client. A
  verifier with no history and no trusted time can still be fooled about time,
  which is why `AuthenticatedClock` fails closed.
- **Fix 4** OAuth: no `jti` replay cache was added. Every request needs a fresh,
  single-use challenge signed with the agent's key, so a replayed token alone
  is useless.
- **Fix 5** uses a trusted dealer that discards the secret after splitting
  (distributed key generation would avoid it), domain-separated SHA-512
  hashing rather than RFC 9591's hash-to-field (not interoperable with other
  FROST libraries), 96-byte signatures, and operators in one process. A root
  below quorum stops heartbeating, so its tree expires within the bound.
- **Fix 6** treats scopes as exact strings; no wildcards or hierarchies.

## Fix 7: zero-knowledge chain proof (prototype)

The agent proves, without revealing its chain:

> I know credentials for every level from this root down to me, each signed by
> its parent, each with a heartbeat for that credential signed by the parent
> and at most 3 epochs old (not in the future); none has expired; no scope
> exceeds its parent's; I own the leaf's identity key; and the requested
> action is within my scope.

Public: root key, the verifier's epoch, the action, a single-use challenge.
Hidden: every name, key, scope and heartbeat epoch below the root.

**ZK mode uses different primitives**, because ECDSA on secp256k1 costs about
1.5 million constraints per signature inside a circuit:

| | Fixes 1–6 | Fix 7 (ZK mode) |
| --- | --- | --- |
| Signatures | ECDSA secp256k1 | EdDSA on BabyJubJub |
| Hash | SHA-256 | Poseidon |
| Heartbeats | signed or hash chain | EdDSA-signed per credential (Fix 2) |
| Scopes | strings | 16-bit mask |

Hash chains are not used inside the circuit: checking a chain value takes a
variable number of hashes, which a circuit can only do up to a fixed bound.
Signed per-child heartbeats keep the cost constant per level.

| File | What |
| --- | --- |
| `zk/circuits/hbhc_chain.circom` | the circuit (template `HbhcChain(D, NB, MAXAGE)`) |
| `zk/setup.sh` | compile depths 1–3, local Groth16 trusted setup |
| `zk/hbhc_zk.js` | agents, credentials, heartbeats, prover, verifier |
| `zk/zk_demo.js` | attacks and benchmark |
| `zk/zk_service.js`, `python/hbhc/zk.py` | Python access; verifier policy in Python |
| `python/tests/test_zk.py` | 12 tests (skipped if `zk/setup.sh` has not run) |

**Attacks** (`node zk/zk_demo.js`, output in `results/zk_demo_output.txt`):
an honest chain is accepted; a replayed proof, a proof with a swapped
challenge or relabelled action, and a proof made for an old epoch are
rejected by the verifier. A self-signed credential, a sibling's heartbeat, a
stale heartbeat, an out-of-scope action, an over-granted scope, an expired
credential, or a prover without the leaf's key cannot produce a proof at all.

**Epoch boundary.** Proving takes about 1–2 s on a laptop and 2–4.4 s on the
VM. The verifier first required the proof's epoch to equal its *current*
epoch, so a proof started near the end of an epoch was refused when it
arrived in the next one (roughly 10–44% of honest proofs, depending on the
machine). The verifier now records the epoch each challenge was issued in;
the proof must be for that epoch and arrive within `proof_ttl` (one epoch,
Δh, by default). Freshness is judged at issue time, so the revocation bound
in ZK mode is W_max + Δh + proof_ttl.

**Audience binding (Fix 9 in ZK form).** With `bind_audience`, the agent puts
Poseidon(3, c, H(verifier ID)) in the circuit's public challenge input
instead of c, naming the verifier it is actually talking to. The verifier
expects the value for its own ID, so a proof relayed from another service is
refused. The circuit already constrains the challenge input, so this needs no
new circuit and no new trusted setup.

**Cost** (snarkjs Groth16 on BN254, 2-core development VM, 10 runs;
`results/zk_fix7.json`):

| Depth | Constraints | Prove ms | Verify ms | Proof |
| --- | --- | --- | --- | --- |
| 1 | 22,629 | 1,966 | 15.5 | 256 B |
| 2 | 41,077 | 3,610 | 16.8 | 256 B |
| 3 | 59,525 | 4,411 | 17.5 | 256 B |

Verification is constant (three pairings) whatever the depth; proving grows
with depth. A native prover (rapidsnark) is typically several times faster than
snarkjs. Proving at this cost suits occasional, sensitive actions, not every
request.

**Limits of the prototype**
- Separate mode: ZK keys and credentials do not interoperate with the ECDSA ones.
- The circuit has a fixed depth, so the verifier learns the depth from which
  verification key it uses. Hiding it needs one max-depth circuit with padding.
- `MAXAGE` (3 epochs) and the 16-bit scope are compiled in.
- The trusted setup is local, single-party: fine for a prototype, not for
  deployment, which needs a public multi-party ceremony (or a transparent
  proof system such as PLONK with KZG from a public setup, or STARKs).
- The verifier cannot remember sentinels for parents it cannot see; explicit
  revocation in ZK mode would need, for example, a public revocation list
  checked inside the circuit.
- The ZK root is a single EdDSA key; a threshold root (Fix 5) would need
  threshold EdDSA on BabyJubJub.
