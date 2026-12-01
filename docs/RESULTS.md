# Results compared with the paper

Our run: Linux x86-64 cloud VM with 2 vCPUs, Python 3.13, Rust 1.97.
Paper: Apple M2 (8 cores), 8 GB RAM, macOS.
The generated tables are in [`results/REPORT.md`](../results/REPORT.md). This
file explains them. The paper's values were transcribed from the arXiv HTML,
so check any number against the PDF before quoting it.

## What matches

**Results that don't depend on hardware match exactly.**
- **Partition test:** heartbeat ages 0–3 are accepted, age 4 is rejected, so revocation happens by 8 s.
- **Bandwidth (Table 5):** every cell matches, computed as 168 B × N / Δh with KB = 1024.
- **Revocation at scale:** all N agents are denied for every N from 10 to 10,000.
- **Sequence-number variant:** all five tests pass.

**Zombie window.**
- Real time, revoking right after a heartbeat (the worst case): ours is **8.03 s** against an 8 s bound (Δh = 2 s), and **40.00 s** against a 40 s bound (Δh = 10 s). The paper reports 7.8 s and 39.2 s. The 0.03 s overshoot is our 50 ms polling step.
- Over 300 simulated revocations at random points in the epoch, the window always falls between Wmax and Wmax + Δh (6.00–7.99 s and 30.00–39.97 s), averaging about Wmax + Δh/2. The paper reports one measurement per setting, close to the worst case.

**Clock skew (Table 7).** Our measured window equals the Theorem 1 bound for every ε. The paper's measured values equal the bound rounded down to a whole epoch: 40 at ε = 5 and 80 at ε = 45, where the bounds are 45 and 85. That points to their measurement being quantised to epochs.

**FPRR (Table 6), base column.**

| drop | ours | paper |
|---|---|---|
| 1% | 0.011% | 0.01% |
| 5% | 0.058% | 0.07% |
| 10% | 0.122% | 0.15% |
| 20% | 0.410% | 0.39% |
| 30% | 1.210% | 1.24% |
| 10%, Wmax = 10 s | 1.08% | 1.11% |

See the next section for why.

**Cascading revocation (49 agents, 4 levels).** Each level's last denial came at 16.2 / 16.3 / 16.2 s, against the paper's 16.0 / 16.0 / 15.4 s. Our root was revoked 4 s after a heartbeat, using our inferred parameters Δh = 10 s and Wmax = 10 s. The paper's numbers fit the same setup.

**Prompt injection.** With guardrails only, 20 post-revocation calls got through. With HBHC, 0 succeeded and 10 were denied. Both match the paper.

**Rust crypto latency (Table 4).** Close to the paper on every signing and verification row:

| operation | ours (ms) | paper (ms) |
|---|---|---|
| heartbeat generation | 0.051 | 0.052 |
| proof creation | 0.052 | 0.050 |
| heartbeat verification | 0.103 | 0.079 |
| full verification | 0.216 | 0.156 |
| auth flow | 0.282 | 0.261 |

**Python crypto latency.** Every row runs at 0.58–0.72× the paper's time, a consistent machine-speed ratio. Credential creation (one hash) is noise at that scale.

## What differs, and why

1. **FPRR is mostly a cold-start effect.**
   - With max age 3, a child that already holds a heartbeat is denied only after 4 heartbeats in a row are lost. At 10% loss that is p⁴ = 0.01%.
   - In the first epochs after spawning, though, a child has nothing older to fall back on, so a single loss of its first heartbeat causes a denial. Over 100 epochs that adds about p/100.
   - The model FPRR = (1/E) Σ p^(min(e, A)+1) gives 0.010 / 0.053 / 0.121 / 0.403 / 1.203%, which matches the paper's column.
   - It also explains their "max consecutive drops = 1" at 1% loss: one drop can't deny anyone in steady state. Steady-state FPRR is 15× lower than Table 6 suggests at 10% loss.
   - **Buffer column:** ours is higher than the paper's at 10% (0.107% vs 0.01%). A buffer of future heartbeats can't help with the very first epoch, so their buffer setup must have differed, for example heartbeats delivered before t = 0. The paper doesn't describe it.

2. **Gossip (Appendix B).** At fan-out 3, ours averages 5.7%, ranging from 0.05% to 11.2% across 50 random overlays; the paper reports 10.84%. At fan-out 5, ours averages 0.67%, and 16 of 50 overlays give 0%; the paper reports 0%.
   - FPRR here is driven by nodes that have no inbound overlay edge, about 99·(1−k/99)⁹⁹ of them.
   - A single random overlay, as in the paper, can land anywhere in that range. Its 10.84% and 0% are each consistent with one sample.

3. **Edge case Δh = 1 s.** The paper reports 4.68 s against a 5 s bound. With max age 3 the bound is 4 s, so that run must have used Wmax = 4 s. Ours gives 4.01 s with Wmax = 3 s and 5.01 s with Wmax = 4 s.
   - Two of the paper's measurements exceed their own bound: the 3-level case (8.16 s vs 8 s) and 50 children (9.04 s vs 8 s). That is most likely polling overhead in real time. On simulated time we get exactly 8.00 s for both.

4. **Rust key generation and child derivation take about 2.8× the paper's time** (0.138 vs 0.050 ms). Each of our agents derives two key pairs (identity and heartbeat), which is two scalar multiplications. The paper's Rust number fits one. Their Python numbers (key gen ≈ 1.9 × heartbeat gen) fit two, so their two implementations probably differ here. See DECISIONS D4.

5. **The future-epoch check conflicts with Table 7.**
   - Algorithm 3 has no future check. Sections 6.2.6 and 6.2.8 say future heartbeats are rejected.
   - With the check on and zero tolerance, a verifier lagging by ε rejects live proofs for the first ε seconds of every epoch (50% of attempts at ε = 5 s, 100% at ε ≥ Δh), and it accepts them only after revocation.
   - The windows in Table 7 can only come from a verifier without that check. We report both versions.

6. **HTTP throughput (Table 11).** These numbers depend on the CPU, so compare per core.
   - **Python** reaches about 1 / (auth-flow time): ours 197 rps at 4.9 ms per flow, theirs 134 rps at 6.8 ms. So the endpoint runs the whole flow on one core, as the paper describes.
   - **Rust** reaches 6,400 rps with keep-alive on 2 vCPUs, which also run the load generator. The paper reaches 19,312 rps on an 8-core M2. Both are CPU-bound at about 0.28 ms of crypto per request.
   - The paper's Rust P99 of "1 ms" at C = 1 and 10 looks like `ab`'s integer-millisecond rounding.

7. **LLM swarm.** The mock LLM, the latencies and the inferred Δh/Wmax mean these are checks of the shape of the results, not of exact values.
   - **Overhead:** 0.31% (24.1 s total, 4.9 ms per tool call) vs the paper's 0.71% (19.6 s, 6.5 ms). With the paper's full 1.3–8.9 s latency range per call, the total is 118 s and the overhead drops to 0.05%. The percentage mostly reflects how long the LLM takes.
   - **Zombie demo:** HBHC allowed 34 calls during an 11.0 s window, then 0, vs the paper's 48 calls in 11.9 s. OAuth allowed 139 calls in 47 s, vs 175 in 44.7 s. Call counts depend on LLM latency.
   - **Credential theft:** the thief was denied at 16.0 s vs the paper's 13.2 s. Both are inside (10, 20]; the difference is where in the epoch the revocation fell. Note the paper's "295×" should be 3600 / 13.2 = 273×.
   - **Stability:** 100% success over 300 s with an auth P99 of 7.6 ms. The paper's 50–95 ms P99 presumably covers the whole tool call.

8. **Not run here: the WAN test (Table 12).** There was no Docker daemon in this environment. `python/experiments/wan/run_wan.sh` runs all seven scenarios plus the 5 s partition test on any machine with Docker.

## Bugs found while reproducing (in our code, now fixed)

- The first cascade run denied levels 2 and 3 at 6.2 s instead of about 16 s. There were two causes:
  - Middle agents stopped heartbeating based on Zombie state, which only an outside observer can know.
  - At an epoch boundary, a middle agent could tick before the root's heartbeat arrived and forward a link one epoch old. With Wmax = Δh that costs a whole epoch.
- The fix: agents emit based only on their own freshness, and middle agents re-forward as soon as a newer parent heartbeat arrives. `test_cascade_levels_die_together_with_one_epoch_slack` guards against this coming back.
- The lesson for anyone implementing HBHC with ancestor-chain checks: forwarding delay at each level eats into the freshness margin unless intermediate agents relay promptly.
