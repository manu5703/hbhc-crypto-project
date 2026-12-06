# Choosing Δh and W_max

The paper picks Δh = 10 s and W_max = 30 s and measures what follows. This
document goes the other way. Given how lossy the network is, how many honest
requests may be falsely denied, and how fast revocation must take effect, it
gives the cheapest settings. The model is in `python/hbhc/tuning.py`.
`python experiments/exp12_tuning.py` validates it against the protocol code,
and `experiments/make_figures.py` draws the figures.

## Model

Notation:

| Symbol | Meaning |
|---|---|
| Δh | heartbeat interval (s) |
| A = W_max/Δh | maximum heartbeat age, in epochs |
| N | buffer: heartbeats for epochs e … e+N−1 are sent at every tick (N = 1: none) |
| r | independent delivery paths (dual-path: r = 2) |
| p | probability that one send is lost |
| ε | verifier clock lag (s) |
| s | heartbeat size: 168 B (ECDSA) or 40 B (hash chain, Fix 3) |

An honest request in epoch e is denied iff every copy of every heartbeat for
epochs e−A … e was lost. From that:

| Quantity | Formula |
|---|---|
| revocation bound | **W_z ≤ (A + N)·Δh + ε** (Theorem 1 is the case N = 1) |
| denial, i.i.d. loss, steady state | (p^r)^((A+1)·N) |
| denial, i.i.d. loss, from spawn | (1/E) Σ_e (p^r)^(Σ_{e'=max(0,e−A)}^{e} min(e', N−1)+1) |
| denial, bursty loss | (p · P_BB(Δh)^(A+N−1))^r |
| bandwidth per child | r·N·s / Δh |

Bursty loss uses the Gilbert model in continuous time. The link is Bad
(dropping everything) a fraction p of the time, in bursts lasting T_b seconds
on average, and P_BB(t) = p + (1−p)·exp(−t / (T_b(1−p))) is the chance it is
still Bad t seconds later. `transport.BurstyChannel` simulates exactly this.

## Findings

1. **The pre-send buffer stretches the revocation window.** Pre-sending N
   epochs of heartbeats (the paper's pre-computation and delivery buffer)
   moves the bound from W_max + Δh to **W_max + N·Δh**. Measured with
   Δh = 2 s and W_max = 6 s, the window is 8, 10, 14 and 22 s for
   N = 1, 2, 4, 8 (`fig_buffer_window`). The paper reports the buffer's lower
   false-denial rate but not this cost. Under bursty loss, a buffer of N is
   *exactly* W_max raised by (N−1)·Δh. Under i.i.d. loss it helps more, but
   only because the copies go out as separate packets, which is redundancy
   (N× bandwidth).

2. **Under i.i.d. loss, only the product r·(A+1)·N matters.** To reach a
   denial rate f, you need k = ⌈ln f / ln p⌉ heartbeats that must all be lost.
   The cheapest setting is one path, no buffer, A + 1 = k and
   Δh = (B − ε)/k, costing **s·k/(B − ε) bytes/s per child**. Bandwidth times
   bound is fixed by the target: halving the revocation time doubles the
   bandwidth. For 10% loss, f = 10⁻⁴ and B = 40 s this gives k = 4,
   Δh = 10 s and W_max = 30 s. That is the paper's default, so its choice is
   optimal for i.i.d. loss.

3. **Real loss is bursty, and then the i.i.d. estimate is far too
   optimistic.** At 10% loss with the paper's defaults:

   | Mean burst | Denied (model) | i.i.d. estimate | Underestimate |
   |---|---|---|---|
   | 5 s | 0.077% | 0.01% | 8× |
   | 10 s | 0.62% | 0.01% | 62× |
   | 30 s | 3.75% | 0.01% | 375× |

   Waiting longer (a larger A) helps little: consecutive heartbeats tend to
   be lost together, so each extra epoch multiplies the denial rate only by
   P_BB(Δh), which is close to 1 when bursts are long compared with Δh.

4. **Path diversity beats time diversity under bursts, at equal cost.**
   Compare, at the same 40 s bound and the same 16.8 B/s per child:
   - one path with Δh = 10 s and W_max = 30 s;
   - two independent paths with Δh = 20 s and W_max = 20 s.

   With 10 s bursts the first denies 0.62% of honest requests and the
   second 0.039%, 16× fewer (`fig_bursty_loss`). With bursts of 10 s,
   **no single-path setting reaches 10⁻⁴ within a 40 s bound at all**. The
   recipe table in exp12 marks it infeasible, while dual-path reaches it at
   25 B/s.

5. **Most of the paper's measured FPRR is cold start.** This was already
   shown in RESULTS.md. The from-spawn formula reproduces the base column
   (0.121% at 10% loss over 100 epochs, steady state 0.01%) and the buffer
   column (0.101% with a 4-epoch buffer: the first epoch has only one copy).
   Delivering the first heartbeat reliably, together with the credential at
   spawn, removes the cold-start term entirely.

## Recipe

1. Measure the loss rate p and, if you can, the typical outage length T_b on
   the heartbeat path.
2. Choose the revocation bound B and the tolerable false-denial rate f.
3. Run `recommend(p, f, B, eps, mean_burst=T_b)`. It returns every feasible
   (Δh, W_max, paths) setting, cheapest first. It keeps W_max ≥ Δh, so
   delivery latency at an epoch boundary never causes a denial.
4. If only dual-path settings are feasible, the network's outages are longer
   than the bound can absorb. Add a second, independent delivery path rather
   than raising W_max.

## Validation

`exp12_tuning.py` runs the real `Agent`/`Verifier` code: 100 children,
1500 epochs and 3 seeds per setting, one request per child per epoch. The 95%
intervals treat each child as an independent cluster, because a child's
consecutive requests share lost heartbeats. Results are in
`results/exp12_tuning.json`, with the tables in
`results/logs/exp12_tuning.log`.
