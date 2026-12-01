# HBHC reproduction report

Ours vs. the paper (arXiv 2605.20704v1). Paper values transcribed from the arXiv HTML.

## Zombie window (Sec. 6.2.1)

| dh / Wmax | ours real-time worst case (s) | ours sim, random phase (s) | bound (s) | paper measured / bound (s) |
|---|---|---|---|---|
| 2 s / 6 s | 8.03 | 6.00–7.99 (mean 7.01) | 8.0 | 7.8 / 8.0 |
| 10 s / 30 s | 40.01 | 30.00–39.97 (mean 34.95) | 40.0 | 39.2 / 40.0 |

## Partition tolerance (Sec. 6.2.2)

Accepted ages: ['0', '1', '2', '3']; first rejected age 4 → revoked by 8 s. Paper: ages 0–3, fails at 4, 8 s. Match: **True**.

## Crypto latency, Table 4 (ms, 100 iterations)

| operation | ours Rust mean | ours Rust P99 | paper Rust mean / P99 | ours Python mean | paper Python mean |
|---|---|---|---|---|---|
| key_generation | 0.1572 | 0.1680 | 0.05 / 0.113 | 0.582 | 1.33 |
| child_derivation | 0.1320 | 0.1571 | 0.048 / 0.076 | 0.577 | 1.31 |
| heartbeat_generation | 0.0526 | 0.0567 | 0.052 / 0.113 | 0.281 | 0.7 |
| heartbeat_verification | 0.0664 | 0.0816 | 0.079 / 0.218 | 1.135 | 2.59 |
| credential_creation | 0.0006 | 0.0009 | 0.0003 / 0.0004 | 0.001 | 0.007 |
| proof_creation | 0.0424 | 0.0493 | 0.05 / 0.06 | 0.309 | 0.71 |
| full_verification | 0.1169 | 0.1257 | 0.156 / 0.368 | 2.279 | 5.41 |
| auth_flow_total | 0.1625 | 0.1781 | 0.261 / 0.398 | 2.877 | 6.82 |

## Bandwidth, Table 5 (ours (paper))

| N | dh=2 s | dh=10 s | dh=30 s |
|---|---|---|---|
| 10 | 840 B/s (840 B/s) | 168 B/s (168 B/s) | 56 B/s (56 B/s) |
| 50 | 4.1 KB/s (4.1 KB/s) | 840 B/s (840 B/s) | 280 B/s (280 B/s) |
| 100 | 8.2 KB/s (8.2 KB/s) | 1.64 KB/s (1.64 KB/s) | 560 B/s (560 B/s) |
| 500 | 41 KB/s (41 KB/s) | 8.2 KB/s (8.2 KB/s) | 2.73 KB/s (2.7 KB/s) |
| 1000 | 82 KB/s (82 KB/s) | 16.4 KB/s (16.4 KB/s) | 5.47 KB/s (5.5 KB/s) |

## Scalability, Table 9

| N | ours Rust mean ms | ours Rust verif/s | ours Rust revoked | paper Rust mean ms / verif/s | ours Python mean ms | ours Python revoked |
|---|---|---|---|---|---|---|
| 10 | 0.087 | 11504 | 10/10 | 0.229 / 4374 | 2.35 | 10/10 |
| 50 | 0.080 | 12450 | 50/50 | 0.211 / 4747 | 2.26 | 50/50 |
| 100 | 0.076 | 13094 | 100/100 | 0.209 / 4774 | 2.36 | 100/100 |
| 500 | 0.077 | 13002 | 500/500 | 0.209 / 4786 | 2.31 | 500/500 |
| 1000 | 0.075 | 13354 | 1000/1000 | 0.211 / 4742 | 2.34 | 1000/1000 |
| 5000 | 0.075 | 13383 | 5000/5000 | 0.209 / 4784 | 2.33 | 5000/5000 |
| 10000 | 0.075 | 13265 | 10000/10000 | 0.208 / 4814 | 2.33 | 10000/10000 |

## Edge cases (Sec. 6.2.6, mode: sim)

| case | ours (s) | bound (s) | paper (s) |
|---|---|---|---|
| dh=1 s, Wmax=3 s | 4.01 | 4.0 | 4.68 / 5 |
| dh=1 s, Wmax=4 s | 5.01 | 5.0 | 4.68 / 5 |
| 3-level grandchild | 8.00 | 8 | 8.16 / 8 |
| 50 children (last) | 8.00 | 8 | 9.04 |

## FPRR, Table 6 (%, mean of 20 runs)

| drop | ours base | paper base | ours buffer | paper buffer | ours dual | paper dual | analytic incl. cold start | steady state drop^4 |
|---|---|---|---|---|---|---|---|---|
| 0% | 0.000 | 0.00 | 0.000 | 0.00 | 0.000 | — | 0.000 | 0.0000 |
| 1% | 0.011 | 0.01 | 0.009 | — | 0.000 | 0.00 | 0.010 | 0.0000 |
| 5% | 0.058 | 0.07 | 0.056 | — | 0.004 | 0.00 | 0.053 | 0.0006 |
| 10% | 0.122 | 0.15 | 0.107 | 0.01 | 0.011 | 0.01 | 0.121 | 0.0100 |
| 20% | 0.410 | 0.39 | 0.212 | — | 0.042 | 0.05 | 0.403 | 0.1600 |
| 30% | 1.210 | 1.24 | 0.342 | — | 0.115 | — | 1.203 | 0.8100 |

Wmax = 10 s at 10% loss: ours 1.08% (paper 1.11%, analytic 1.09%).

## Clock skew, Table 7 (verifier lags by ε)

| ε (s) | ours Wz, Alg. 3 as printed | ours Wz, future check on | live auths rejected (future check on) | bound | paper Wz / bound |
|---|---|---|---|---|---|
| 0 | 40.00 | 40.00 | 0% | 40 | 40 / 40 |
| 5 | 45.00 | 45.00 | 50% | 45 | 40 / 45 |
| 10 | 50.00 | 50.00 | 100% | 50 | 50 / 50 |
| 20 | 60.00 | 60.00 | 100% | 60 | 60 / 60 |
| 30 | 70.00 | 70.00 | 100% | 70 | 70 / 70 |
| 45 | 85.00 | 85.00 | 100% | 85 | 80 / 85 |

## Gossip FPRR, Appendix B (%, 10% per-hop loss)

| fan-out | ours mean | ours range over overlays | overlays with 0% | paper |
|---|---|---|---|---|
| 2 | 19.92 | 8.45–29.42 | 0/50 | — |
| 3 | 5.67 | 0.05–11.16 | 0/50 | 10.84 |
| 4 | 1.90 | 0.00–6.07 | 4/50 | — |
| 5 | 0.67 | 0.00–3.03 | 16/50 | 0.0 |
| 6 | 0.16 | 0.00–1.02 | 37/50 | — |
| 8 | 0.10 | 0.00–1.01 | 43/50 | — |

## Sequence-number variant (Experiment 20)

| test | result |
|---|---|
| 1_in_order | True |
| 2_replay_rejected | True |
| 3_jump_k_accepted | True |
| 4_jump_k_plus_1_rejected | True |
| 5_zombie_auths_after_stop | 3 |
| 5_zombie_window_s | 30.0 |
| 5_bound_s | 30.0 |
| 5_ok | True |

## Concurrent HTTP, Table 11 (localhost, 10 CPUs)

| C | impl | mean ms | P99 ms | rps | paper mean / P99 / rps |
|---|---|---|---|---|---|
| 1 | Python | 3.60 | 3.94 | 278 | 8.37 / 10.28 / 119 |
| 10 | Python | 30.89 | 32.67 | 322 | 73.8 / 116.0 / 134 |
| 100 | Python | 303.59 | 336.52 | 312 | 693.8 / 917.6 / 134 |
| 1 | Rust | 0.19 | 0.23 | 5128 | 0.36 / 1 / 2765 |
| 1 | Rust (new conn/req) | 0.39 | 0.78 | 2561 | 0.36 / 1 / 2765 |
| 10 | Rust | 0.41 | 0.74 | 24546 | 0.62 / 1 / 16141 |
| 10 | Rust (new conn/req) | 3.16 | 9.75 | 3165 | 0.62 / 1 / 16141 |
| 100 | Rust | 3.69 | 8.58 | 27082 | 5.18 / 34 / 19312 |
| 100 | Rust (new conn/req) | 30.03 | 94.70 | 3327 | 5.18 / 34 / 19312 |
| 500 | Rust | 21.57 | 84.29 | 22791 | 28.9 / 76 / 17294 |
| 500 | Rust (new conn/req) | 150.65 | 2056.95 | 3018 | 28.9 / 76 / 17294 |
| 1000 | Rust | 166.19 | 2895.73 | 5636 | 54.9 / 87 / 18214 |
| 1000 | Rust (new conn/req) | 424.48 | 22637.89 | 1661 | 54.9 / 87 / 18214 |

## LLM swarm (Sec. 6.2.11, backend: mock, dh=10 s, Wmax=10 s)

| scenario | ours | paper |
|---|---|---|
| overhead | 117793 → 117954 ms (0.14%), 11.50 ms/call | 19561 → 19700 ms (0.71%), 6.5 ms/call |
| zombie | OAuth 137 calls / 45.6 s; HBHC 33 calls in 10.6 s, then 0 allowed | 175 / 44.7 s; 48 in 11.9 s, then 0 (bound 20 s) |
| injection | guardrail 20 allowed; HBHC 0 allowed / 10 denied | 20; 0 / 10 |
| cascade | L1 16.1, L2 16.1, L3 16.2 s (all denied: True) | 16.0, 16.0, 15.4 s (bound 20 s) |
| theft | thief denied at 16.1 s (224× vs 3600 s) | 13.2 s ('295×'; 3600/13.2 = 273) |
| stability | 100.00% success over 300 s, auth P99 16.35 ms | 100%, P99 50–95 ms |


Machine: macOS-26.7.1-arm64-arm-64bit-Mach-O, 10 CPUs, Python 3.15.2. Paper: Apple M2, 8 GB, macOS.
