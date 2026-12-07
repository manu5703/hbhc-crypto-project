# HBHC-v2: anchored trust, audience binding, self-generated keys

Fixes 1–7 (`docs/IMPROVEMENTS.md`) close the gaps in the paper's protocol as
written. Three attacks still work with every one of them switched on. HBHC-v2
adds three more switches (Fixes 8–10) that stop them. It also comes with a
symbolic model (ProVerif, `formal/`) that finds each attack automatically in
the weaker variants and checks the security properties of the full design.

```python
from hbhc import Params
p = Params.v2(dh=10, w_max=30)    # Fixes 1, 2, 4, 6, 8, 9, 10
p = Params.v2(hb_scheme="hashchain")   # ... plus Fix 3
```

All new switches are off by default. The paper's protocol, Fixes 1–7 and the
existing Python ↔ Rust test vectors are unchanged. Fixes 8–10 are in both
Python and Rust (`Params::v2`, `create_credential_v2`, `auth_proof_full`,
`Verifier::verify_full`). Seven new cross-language checks, 80 in all, include a
Python v2 proof accepted by the Rust verifier.

## 1. The three attacks

Each attack has a before/after test in `python/tests/test_v2.py` and a demo
in `python examples/attacks_demo.py` (attacks 8–10).

| # | Attack | With Fixes 1, 2, 4, 6 | With v2 |
|---|---|---|---|
| 8 | A compromised agent spawns a child named like the root. Registration overwrites the root's key; the attacker mints a backdoor agent. | backdoor still accepted 120 s after its parent was revoked; honest tree broken | `bad_heartbeat_signature`; honest tree unaffected; re-pinning the root raises `TrustConflict` |
| 8b | Same, using the name of an honest intermediate agent ("pinning only the root is not enough") | accepted | `bad_heartbeat_signature` |
| 9 | A malicious service relays another verifier's challenge to the agent and forwards the proof | accepted | `wrong_audience`; rewriting the audience field gives `bad_child_signature` |
| 10 | A compromised parent recomputes its child's private key and acts as the child | accepted (and the audit log blames the child) | `bad_child_signature` |

**Root cause of 8.** Trust is keyed by agent IDs that agents choose
themselves, and every agent registers its children with every verifier
(DECISIONS D10). With an ID-keyed registry, signing credentials (Fix 1) does
not help: the signature is checked against whatever key is registered under
the parent's name.

**Root cause of 9.** The proof signs `c ‖ epoch ‖ σh ‖ H(action)`, which names
no verifier. Single-use challenges do not stop relaying, because the relayed
challenge is used only once, at the real verifier.

**Root cause of 10.** `sk_child = HDDerive(cdk_parent, id)` (paper Sec. 4.2),
so every ancestor can compute every descendant's key.

## 2. Design

### Fix 8: anchored trust (`anchored_trust=True`, needs Fix 1)

- The parent-signed credential also carries the child's own heartbeat public
  key `hpk`. It is signed under a new domain tag, `hbhc-cred-v2`, so a v1
  signature can never cover a v2 layout.
- A verifier holds **only root keys**. A root ID, once pinned, cannot be bound
  to another key (`TrustConflict`). Registering a non-root is a no-op.
- To verify a chain, the key for each link is taken from the parent's
  credential one level up. That credential is itself checked one level further
  up, so every key used is certified by a chain of signatures ending at a
  pinned root. This is X.509 path validation applied to heartbeats.
- Explicit-revocation sentinels (Fix 4) are remembered by **key**, not by ID.
  A sentinel is self-signed ("key K is revoked"), so only K's holder can
  produce one. That makes accepting it from anyone safe, and spoofing one for
  another key fails (test `test_v2_self_signed_sentinel_for_another_key_is_ignored`).

**Effect on deployment.** The paper's protocol needs every verifier to hold
every agent's heartbeat key, distributed out of band: O(N) state. That
contradicts the claim that no online infrastructure is needed, and it is the
interface attack 8 uses. With Fix 8 a verifier holds one key per root,
whatever the size of the swarm (`exp14`: 111 keys → 1).

### Fix 9: audience and channel binding (`bind_audience=True`)

- Each verifier has a `verifier_id`, such as its URL.
- The agent adds `H("hbhc-aud-v1", lp(audience) ‖ channel_binding)` to the
  data it signs, and puts `audience` in the proof.
- The verifier rejects any audience other than its own, then checks the
  signature over its own ID.
- `channel_binding` is optional and is meant for a TLS exporter value
  (RFC 9266). The verifier passes its own view of the channel, so a
  man-in-the-middle with a different TLS session fails as well.
- An honest agent takes the audience from its own connection, never from the
  peer's message. This is the same rule as `aud` in OAuth and DPoP's `htu`.

### Fix 10: self-generated keys (`self_keys=True`)

The child generates its own key pair and hands its parent only the public
keys, as in a certificate signing request. The parent certifies them; it never
learns the private key. Hierarchical derivation is no longer needed once
credentials are signed (Fix 1). The paper uses it only so that a parent
"knows" its child's key, which is exactly the property to avoid.

A compromised parent can still issue a *new* credential with the same ID and
its own key. That is inherent in delegation, but it is now visible: audit logs
should record the credential's key or digest, not its ID.

## 3. Security argument

The argument has two parts:

1. **Symbolic.** Five correspondence properties are checked by ProVerif.
2. **Arithmetic.** The timing bound follows from them and the verifier's
   freshness rule.

### 3.1 Properties (formal/gen_models.py)

The model is depth 2: an honest root R, any number of middle agents M, and
any number of leaves L under each M. Any M or L can be compromised at any
time. There are any number of verifiers, and a Dolev-Yao attacker controls
the network. The verifier's `Accept(v, m, mpk, e1, l, lpk, e2, ch, a)` event
is the conclusion of a full chain check.

| | Property | Meaning |
|---|---|---|
| A1 | Accept ⇒ RootHB(m, e1) | the root heartbeated top-level agent m for epoch e1 |
| A2 | Accept ⇒ HB(mpk, l, e2) ∨ CorruptMid(mpk) | the leaf's heartbeat came from the middle agent in the chain |
| A3 | Accept ⇒ Issue(mpk, l, lpk) ∨ CorruptMid(mpk) | that middle agent issued the leaf's credential |
| A4 | Accept ∧ LeafKey(lpk) ⇒ Prove(lpk, v, ch, a) ∨ CorruptLeaf ∨ CorruptMid | an honest leaf meant this proof for this verifier, challenge and action |
| A5 | Accept ∧ LeafKey(lpk) ⇒ ProveAny(lpk, ch, a) ∨ CorruptLeaf(lpk) | an honest leaf's key was used by the leaf itself, even if its parent is compromised |

### 3.2 Ablation

`python formal/run.py` checks 13 variants with ProVerif 2.05 and writes the
table to `formal/RESULTS.md`. Each variant differs from its neighbour in one
switch. ProVerif confirmed every one of the 65 cells below, which had been
predicted beforehand in `gen_models.EXPECTED`; `run.py` fails if any cell
changes. Each model also passes a sanity check that an honest leaf can be
accepted, so no ✓ is vacuous. The whole run takes about a second.

With `--html`, ProVerif writes each attack as a trace (`formal/out/`). Two
examples:

- **Shipped design, A1 (attack 8).** The attacker inserts
  `registry(rid, pk(attacker))`. The verifier looks up the root ID, gets the
  attacker's key, and accepts.
- **v2 without Fix 9, A4 (attack 9).** The leaf proves for audience `a_11`, and
  verifier `a_9` accepts the same challenge.

| Variant | A1 | A2 | A3 | A4 | A5 |
|---|---|---|---|---|---|
| Paper, operator-only registry | ✗ | ✗ | ✗ | ✗ | ✗ |
| Paper, agents register (as implemented) | ✗ | ✗ | ✗ | ✗ | ✗ |
| Fixes 1, 2, 6, operator-only registry | ✓ | ✓ | ✓ | ✗ | ✗ |
| Fixes 1, 2, 6, agents register (as implemented) | ✗ | ✗ | ✗ | ✗ | ✗ |
| … + root key pinned | ✓ | ✗ | ✗ | ✗ | ✗ |
| … + Fix 8 anchored trust | ✓ | ✓ | ✓ | ✗ | ✗ |
| … + Fix 9 audience binding | ✓ | ✓ | ✓ | ✓ | ✗ |
| … + Fix 10 = **HBHC-v2** | ✓ | ✓ | ✓ | ✓ | ✓ |
| HBHC-v2 without Fix 8 | ✗ | ✗ | ✗ | ✓ | ✓ |
| HBHC-v2 without Fix 9 | ✓ | ✓ | ✓ | ✗ | ✓ |
| HBHC-v2 without Fix 10 | ✓ | ✓ | ✓ | ✓ | ✗ |
| HBHC-v2 without Fix 2 | ✗ | ✗ | ✓ | ✓ | ✓ |
| HBHC-v2 without Fix 6 | ✓ | ✓ | ✓ | ✗ | ✗ |

What the table says:

- **Rows 3–4.** Fixes 1, 2 and 6 secure the paper's protocol *if* only
  operators can register keys. The implementation lets agents register their
  children, and that alone breaks every property.
- **Row 5.** Pinning the root restores only A1. Intermediate names can still
  be hijacked.
- **Last five rows.** Every v2 switch is necessary: removing any one of them
  breaks exactly the properties it is responsible for.

### 3.3 Revocation bound under compromise

**Theorem (v2).** Let P be an uncompromised agent (or the root) that stops
heartbeating its child m at time t_r. Then every proof whose chain contains
m's credential is rejected by every verifier from time
t_r + (A + N)·Δh + ε on. This includes proofs from descendants of m that
the attacker minted after compromising m.

Here A = W_max/Δh, N is the delivery buffer (1 = none; see
`docs/TUNING.md`), and ε is the verifier's clock lag.

*Proof sketch.*

1. By A1/A2, which hold for each link because each link is verified the same
   way, an accepted link P → m at epoch e implies that P heartbeated m for e.
2. After t_r, P sends heartbeats for epochs up to at most
   ⌊t_r/Δh⌋ + N − 1, counting the ones pre-sent in the buffer.
3. The verifier accepts only while now_epoch − e ≤ A.
4. So acceptance ends before (⌊t_r/Δh⌋ + N + A)·Δh + ε
   ≤ t_r + (A + N)·Δh + ε.
5. Why a compromised m cannot route around itself: under Fix 8 the only
   credential binding m's heartbeat key to the root's chain is m's own,
   signed by P. Any descendant chain therefore passes through the link
   P → m.
6. In the paper's protocol, step 5 fails. Attack 8 builds a chain that never
   mentions m.

## 4. Cost

`python experiments/exp14_v2_cost.py` (Python, so the numbers are relative;
see `results/exp14_v2_cost.json`):

| Mode | Keys a verifier holds (111 agents) | Prove + verify, depth 1 | Depth 3 | Proof JSON, depth 1 / 3 |
|---|---|---|---|---|
| Paper | 111 | 2.51 ms | 4.66 ms | 610 / 1498 B |
| Fixes 1, 2, 4, 6 | 111 | 2.49 ms | 4.69 ms | 774 / 1954 B |
| HBHC-v2 | **1** | 2.51 ms | 4.70 ms | 930 / 2388 B |
| HBHC-v2 + hash chains | **1** | 1.41 ms | 1.43 ms | 987 / 2559 B |

- **Verifier state:** one key per root instead of one per agent.
- **Verification time:** unchanged within noise. Each parent key is now parsed
  from the credential instead of looked up, and credential signatures are
  cached as before.
- **Proof size:** one more key per credential, about 150 bytes per level as
  hex JSON (64 bytes in binary).

## 5. Limits

- **Rust.** Rust has no agent layer, so Fix 10 there is the `self_keys`
  switch plus a test showing that a derived key no longer signs as the child.
- **ZK mode (Fix 7).** Fix 9 is carried over (the public challenge is
  Poseidon(3, c, H(verifier ID)); see IMPROVEMENTS.md, Fix 7). Fixes 8 and 10
  already hold there: the circuit checks every parent by key, and agents make
  their own keys.
- **What the formal model leaves out.** It abstracts time, clocks, sentinels,
  hash chains, the threshold root and ZK. Signatures are assumed perfect
  (EUF-CMA) and hashes one-way. The timing bound is the arithmetic step in
  §3.3, not a ProVerif result. The model has depth 2; the per-link checks are
  identical at every depth, which is the induction step.
- **Root compromise.** Still the single point of failure. Fix 5 (threshold
  root) addresses it.
- **Prior work.** Each mechanism is standard on its own: certification paths
  (X.509), audience and channel binding (OAuth `aud`, DPoP, RFC 9266), and
  CSR-style key generation. The contribution is showing that the heartbeat
  protocol needs all three, with a machine-checked ablation, and that its
  revocation bound then survives compromised intermediate agents.
