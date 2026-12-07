# HBHC: Heartbeat-Bound Hierarchical Credentials

An implementation of the protocol in Deochake, *Heartbeat-Bound Hierarchical
Credentials: Cryptographic Revocation for AI Agent Swarms*, arXiv 2605.20704v1
(May 2026), built as the paper describes it. It includes the paper's two
implementations (a Python reference and a Rust version), tests, and a script
for every experiment in the paper's evaluation.

**Improvements.** Fixes 1–6 from our follow-up work are implemented in both
Python and Rust behind switches in `Params`, and Fix 7 (zero-knowledge chain
proofs) is a prototype in `zk/` (run `zk/setup.sh`, then `node zk/zk_demo.js`). Fixes 1–6 are all off by default, so the paper's
protocol is unchanged unless you turn them on. See
[`docs/IMPROVEMENTS.md`](docs/IMPROVEMENTS.md) and run
`python examples/attacks_demo.py` for each attack before and after its fix.

**HBHC-v2 (Fixes 8–10).** Three attacks still work with Fixes 1–7 on: an
agent-ID collision that takes over the root, proofs relayed to another
verifier, and parents signing as their children. `Params.v2()` adds anchored
trust, audience binding and self-generated keys; see
[`docs/HBHC_V2.md`](docs/HBHC_V2.md). A ProVerif model in `formal/` checks
five properties across 13 protocol variants (`./formal/install_proverif.sh`,
then `python formal/run.py`).

**Choosing Δh and W_max.** `hbhc/tuning.py` predicts the revocation bound,
false-denial rate and bandwidth in closed form, including bursty loss and
pre-sent buffers, and recommends the cheapest settings for a target. It is
validated against the protocol code in `exp12_tuning.py`; see
[`docs/TUNING.md`](docs/TUNING.md).

The paper says its code is open source but gives no link, so this was written
from the paper alone. Wherever the paper is silent, the choice made is recorded
in [`docs/DECISIONS.md`](docs/DECISIONS.md).

```
python/hbhc/           protocol (Python reference, python-ecdsa)
  primitives.py        SHA-256, HMAC KDF, ECDSA secp256k1 (raw r||s, low-s, RFC 6979)
  keys.py              identity / heartbeat / child-derivation keys, BIP-32-style HDDerive
  heartbeat.py         Algorithm 1, 168-byte wire format, sentinel, pre-computation
  credential.py        credential + hb_binding = H(hpk_p || id_c)
  proof.py             Algorithm 2, heartbeat bundles, ancestor chain links
  verifier.py          Algorithm 3 (verify_auth) + stateful Verifier (trust cache, challenges, chain)
  sequence.py          monotonic sequence-number variant
  agent.py             agents, heartbeat loop, Active/Zombie/Terminated, 3 revocation modes
  scheduler.py         simulated-time and real-time (asyncio) schedulers
  transport.py         lossy channels, partitions, dual-path, gossip overlay
  integration_oauth.py JWT claims hb_binding/hpk_parent/hb_epoch_min, heartbeat grant, resource server
  integration_vc.py    W3C VC 2.0 HeartbeatBoundStatus2025 + DID document
  server.py            FastAPI service (benchmark endpoint, /challenge, /verify, /token)
  vectors.py           deterministic cross-language test vectors
  tuning.py            closed-form model: bound, false-denial rate, bandwidth; recommend()
python/tests/          pytest suite, including one test per verification check failing on its own
python/examples/demo.py  one-second walkthrough on simulated time
python/experiments/    one script per paper table/figure + make_report.py
rust/                  k256 library, actix-web server, benchmark, ab-style load generator, vector checker
formal/                ProVerif model generator (13 variants), runner, results table
docs/DECISIONS.md      every interpretation of the paper, plus known gaps of the protocol as written
docs/HBHC_V2.md        Fixes 8-10, security properties, ablation, revocation theorem
docs/TUNING.md         parameter model, validation, recipes
docs/RESULTS.md        ours vs. paper, with explanations of every difference
docs/test_vectors.json Python ↔ Rust byte-compatibility vectors
results/               JSON outputs and the generated REPORT.md from our run
```

## Quick start

```bash
cd python
pip install -r requirements.txt
python -m pytest -q tests           # 127 tests (12 need the ZK build: zk/setup.sh)
python examples/demo.py             # selective + implicit revocation timeline

cd ../rust
cargo build --release && cargo test --release --lib
./target/release/hbhc-vectors ../docs/test_vectors.json   # 80 checks, 0 mismatches

cd ../formal                         # ProVerif (needs OCaml: brew install ocaml)
./install_proverif.sh && python3 run.py

cd ../zk                             # ZK prototype (needs node and Rust; circom is
PATH="$HOME/.cargo/bin:$PATH" ./setup.sh   # installed into ~/.cargo/bin)
```

To reproduce everything: `./run_all.sh` (about 25 minutes, mostly real-time
experiments). Run it on an idle machine. Then read `results/REPORT.md`.

## Using the library

```python
from hbhc import Agent, Network, Params, SimScheduler, Verifier
from hbhc.clock import FuncClock

p = Params(dh=10, w_max=30)                 # paper defaults; bound = 40 s
s = SimScheduler(); net = Network(s)        # or AsyncioScheduler() for real time
v = Verifier(p, FuncClock(s.now))           # local clock + cached keys only
root = Agent.root("orchestrator", p, s, net, [v])
worker = root.spawn("worker-1")             # derives keys, issues credential, starts heartbeats
assert worker.authenticate(v).ok            # challenge -> Algorithm 2 -> Algorithm 3
root.revoke()                               # implicit revocation: heartbeats stop
s.run_until(s.now() + 40)
assert not worker.authenticate(v).ok        # denied within Wmax + dh
```

The lower-level functions mirror the paper: `heartbeat_gen` (Algorithm 1),
`auth_proof` (Algorithm 2) and `verify_auth` (Algorithm 3).

## Where each part of the paper lives

| Paper | Here |
|---|---|
| Key hierarchy, HDDerive, KDF | `keys.py`, `rust/src/lib.rs` |
| Algorithm 1 HeartbeatGen, 168 B heartbeat | `heartbeat.py` |
| Algorithm 2 AuthProof | `proof.py` |
| Algorithm 3 VerifyAuth | `verifier.py::verify_auth` (as printed), `Verifier.verify` (+ chain, challenges) |
| Implicit / explicit (sentinel) / selective revocation | `Agent.revoke`, `revoke_explicit`, `revoke_child` |
| State machine, Invariants 1–2 | `Agent.state`, `tests/test_agents.py` |
| Theorem 1 bound, Theorem 2 partition tolerance, Corollary 1 | `Params.zombie_bound`, tests, exp01/exp02 |
| Sequence-number variant | `sequence.py`, exp10 |
| Push / pre-computation / grace / dual-path / gossip | `transport.py`, `Agent(buffer_epochs=…)`, `Params(grace_epochs=…)` |
| OAuth 2.0 / JWT integration, heartbeat grant | `integration_oauth.py`, `server.py /token` |
| W3C VC `HeartbeatBoundStatus2025` | `integration_vc.py` |
| Python (FastAPI) and Rust (actix-web) services | `server.py`, `rust/src/bin/server.rs` |

## Experiments

| Paper | Script | Notes |
|---|---|---|
| 6.2.1 zombie window, Table 3 | `exp01_zombie_window.py` | real time (worst case) + 300 simulated random-phase trials |
| 6.2.2 partition tolerance | `exp02_partition.py` | |
| 6.2.3 Table 4 latency | `exp03_latency.py`, `rust: hbhc-bench` | 100 iterations + 10 warm-up |
| 6.2.4 Table 5 bandwidth | `exp04_bandwidth.py` | analytic + measured |
| 6.2.5 Table 9 scalability | `exp05_scalability.py`, `hbhc-bench` | N = 10 … 10,000 |
| 6.2.6 edge cases | `exp06_edge_cases.py [--realtime]` | |
| 6.2.7 Table 6 FPRR | `exp07_fprr.py` | 20 seeds; base / buffer / dual-path |
| 6.2.8 Table 7 clock skew | `exp08_clock_skew.py` | with and without the future-epoch check |
| Appendix B gossip | `exp09_gossip.py` | 50 random overlays per fan-out |
| Experiment 20 sequence counter | `exp10_sequence.py` | |
| 6.2.9 Table 11 HTTP | `exp11_http.py --rust rust/target/release` | Python: httpx; Rust: hbhc-load (ab-style) |
| 6.2.10 Table 12 WAN | `experiments/wan/run_wan.sh` | needs Docker + `tc netem` |
| 6.2.11 LLM swarm | `experiments/llm/swarm.py` | mock LLM by default; `--backend openai` for gpt-4o-mini |
| (new) tuning model | `exp12_tuning.py`, `make_figures.py` | i.i.d. and bursty loss, buffer window, recipes |
| (new) HBHC-v2 cost | `exp14_v2_cost.py` | verifier state, latency, proof size per mode |

`python experiments/make_report.py` puts every result next to the paper's
number in `results/REPORT.md`. [`docs/RESULTS.md`](docs/RESULTS.md) explains
the differences.
