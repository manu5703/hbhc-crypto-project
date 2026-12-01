"""Build results/REPORT.md: every experiment next to the paper's number.
Reads whatever results/*.json exist; missing experiments are skipped."""
from __future__ import annotations

import json
import os

from common import RESULTS
import paper_values as PV


def load(name):
    p = os.path.join(RESULTS, f"{name}.json")
    if not os.path.exists(p):
        return None
    with open(p) as f:
        return json.load(f)


def md(rows, header):
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out) + "\n"


def bw(bps):
    return f"{bps:.0f} B/s" if bps < 1000 else f"{bps / 1024:.3g} KB/s"


def f(x, nd=2):
    return "—" if x is None else (f"{x:.{nd}f}" if isinstance(x, (int, float)) else str(x))


def main():
    S = ["# HBHC reproduction report\n",
         "Ours vs. the paper (arXiv 2605.20704v1). Paper values transcribed from the arXiv HTML.\n"]
    m = None

    r = load("exp01_zombie_window")
    if r:
        m = r["machine"]
        rows = []
        for k, dh in (("dh2", 2), ("dh10", 10)):
            e = r[k]
            s = e["sim_random_phase"]
            pm, pb = PV.ZOMBIE_WINDOW[dh]
            rows.append([f"{dh} s / {e['w_max']:g} s", f(e.get("realtime_worst_case_s")),
                         f"{f(s['min'])}–{f(s['max'])} (mean {f(s['mean'])})", e["bound"], f"{pm} / {pb}"])
        S += ["## Zombie window (Sec. 6.2.1)\n",
              md(rows, ["dh / Wmax", "ours real-time worst case (s)", "ours sim, random phase (s)",
                        "bound (s)", "paper measured / bound (s)"])]

    r = load("exp02_partition")
    if r:
        S += ["## Partition tolerance (Sec. 6.2.2)\n",
              f"Accepted ages: {[a for a, ok in r['ages'].items() if ok]}; first rejected age "
              f"{r['first_rejected_age']} → revoked by {r['revocation_s']:g} s. Paper: ages 0–3, fails at 4, 8 s. "
              f"Match: **{r['match']}**.\n"]

    r, rb = load("exp03_latency"), load("rust_bench")
    if r or rb:
        rows = []
        for op, (rm, rp, pym) in PV.TABLE4_LATENCY_MS.items():
            py = r["ops"][op] if r else None
            ru = rb["ops"][op] if rb else None
            rows.append([op, f(ru and ru["mean"], 4), f(ru and ru["p99"], 4), f"{rm} / {rp}",
                         f(py and py["mean"], 3), pym])
        S += ["## Crypto latency, Table 4 (ms, 100 iterations)\n",
              md(rows, ["operation", "ours Rust mean", "ours Rust P99", "paper Rust mean / P99",
                        "ours Python mean", "paper Python mean"])]

    r = load("exp04_bandwidth")
    if r:
        rows = []
        for n in (10, 50, 100, 500, 1000):
            rows.append([n] + [f"{bw(r['cells'][f'{n}@{dh}']['analytic_Bps'])} ({PV.TABLE5_BANDWIDTH[n][dh]})"
                               for dh in (2, 10, 30)])
        S += ["## Bandwidth, Table 5 (ours (paper))\n", md(rows, ["N", "dh=2 s", "dh=10 s", "dh=30 s"])]

    r, rb = load("exp05_scalability"), load("rust_bench")
    if r or rb:
        rows = []
        py = {x["n"]: x for x in (r["runs"] if r else [])}
        ru = {x["n"]: x for x in (rb["scalability"] if rb else [])}
        for n, (pm, pp, pv) in PV.TABLE9_SCALABILITY.items():
            a, b = ru.get(n), py.get(n)
            rows.append([n, f(a and a["mean_ms"], 3), f(a and a["verif_per_s"], 0),
                         f"{a['revoked']}/{n}" if a else "—", f"{pm} / {pv:.0f}",
                         f(b and b["latency_ms"]["mean"], 2), f"{b['revoked']}/{n}" if b else "—"])
        S += ["## Scalability, Table 9\n",
              md(rows, ["N", "ours Rust mean ms", "ours Rust verif/s", "ours Rust revoked",
                        "paper Rust mean ms / verif/s", "ours Python mean ms", "ours Python revoked"])]

    r = load("exp06_edge_cases")
    if r:
        rows = [["dh=1 s, Wmax=3 s", f(r["dh1_wmax3"]["window_s"]), r["dh1_wmax3"]["bound_s"], "4.68 / 5"],
                ["dh=1 s, Wmax=4 s", f(r["dh1_wmax4"]["window_s"]), r["dh1_wmax4"]["bound_s"], "4.68 / 5"],
                ["3-level grandchild", f(r["three_level"]["window_s"]), 8, "8.16 / 8"],
                ["50 children (last)", f(r["fifty_children"]["all_denied_by_s"]), 8, "9.04"]]
        S += [f"## Edge cases (Sec. 6.2.6, mode: {r['mode']})\n",
              md(rows, ["case", "ours (s)", "bound (s)", "paper (s)"])]

    r = load("exp07_fprr")
    if r:
        rows = []
        for d, (pb, pbuf, pdual, pmax) in PV.TABLE6_FPRR.items():
            c = r["cells"][str(d)]
            rows.append([f"{d:.0%}", f"{c['base']['mean_pct']:.3f}", f(pb), f"{c['buffer']['mean_pct']:.3f}", f(pbuf),
                         f"{c['dual']['mean_pct']:.3f}", f(pdual), f"{c['analytic_base_pct']:.3f}",
                         f"{c['steady_state_pct']:.4f}"])
        S += [f"## FPRR, Table 6 (%, mean of {r['seeds']} runs)\n",
              md(rows, ["drop", "ours base", "paper base", "ours buffer", "paper buffer", "ours dual",
                        "paper dual", "analytic incl. cold start", "steady state drop^4"]),
              f"Wmax = 10 s at 10% loss: ours {r['cells']['wmax10_at_10pct']['mean_pct']:.2f}% "
              f"(paper {PV.FPRR_WMAX10_AT_10PCT}%, analytic {r['cells']['wmax10_at_10pct']['analytic_pct']:.2f}%).\n"]

    r = load("exp08_clock_skew")
    if r:
        rows = []
        for eps, (pm, pb, px) in PV.TABLE7_SKEW.items():
            c = r["table7"][str(eps)]
            rows.append([eps, f(c["alg3_as_printed_window_s"]), f(c["window_s"]),
                         f"{c['pre_revocation_future_reject_frac']:.0%}", 40 + eps, f"{pm} / {pb}"])
        S += ["## Clock skew, Table 7 (verifier lags by ε)\n",
              md(rows, ["ε (s)", "ours Wz, Alg. 3 as printed", "ours Wz, future check on",
                        "live auths rejected (future check on)", "bound", "paper Wz / bound"])]

    r = load("exp09_gossip")
    if r:
        rows = [[k, f"{v['mean_pct']:.2f}", f"{v['min_pct']:.2f}–{v['max_pct']:.2f}",
                 f"{v['runs_with_zero_fprr']}/{r['seeds']}", PV.GOSSIP_FPRR.get(int(k), "—")]
                for k, v in r["fanout"].items()]
        S += ["## Gossip FPRR, Appendix B (%, 10% per-hop loss)\n",
              md(rows, ["fan-out", "ours mean", "ours range over overlays", "overlays with 0%", "paper"])]

    r = load("exp10_sequence")
    if r:
        S += ["## Sequence-number variant (Experiment 20)\n",
              md([[k, v] for k, v in r["results"].items()], ["test", "result"])]

    r = load("exp11_http")
    if r:
        rows = []
        for c, v in r.get("python", {}).items():
            p = PV.TABLE11_HTTP[int(c)]["python"]
            rows.append([c, "Python", f(v["mean_ms"]), f(v["p99_ms"]), f(v["rps"], 0), f"{p[0]} / {p[1]} / {p[2]}"])
        for c, v in r.get("rust", {}).items():
            if not isinstance(v, dict):
                continue
            cc = int(str(c).split("_")[0])
            p = PV.TABLE11_HTTP[cc]["rust"]
            rows.append([cc, "Rust" + ("" if v.get("keepalive", True) else " (new conn/req)"), f(v["mean_ms"]),
                         f(v["p99_ms"]), f(v["rps"], 0), f"{p[0]} / {p[1]} / {p[2]}"])
        S += [f"## Concurrent HTTP, Table 11 (localhost, {r.get('cpus')} CPUs)\n",
              md(rows, ["C", "impl", "mean ms", "P99 ms", "rps", "paper mean / P99 / rps"])]

    r = load("exp13_llm_mock") or load("exp13_llm_openai")
    if r:
        S += [f"## LLM swarm (Sec. 6.2.11, backend: {r['backend']}, dh={r['dh']:g} s, Wmax={r['w_max']:g} s)\n"]
        o = r.get("overhead")
        rows = []
        if o:
            rows.append(["overhead", f"{o['baseline_ms']:.0f} → {o['hbhc_ms']:.0f} ms ({o['overhead_pct']:.2f}%), "
                         f"{o['per_call_auth_ms_mean']:.2f} ms/call", "19561 → 19700 ms (0.71%), 6.5 ms/call"])
        z = r.get("zombie")
        if z:
            rows.append(["zombie", f"OAuth {z['oauth_calls_after_kill']} calls / {z['oauth_last_call_s']:.1f} s; "
                         f"HBHC {z['hbhc_calls_after_kill']} calls in {z['hbhc_zombie_window_s']:.1f} s, then "
                         f"{z['hbhc_allowed_after_window']} allowed", "175 / 44.7 s; 48 in 11.9 s, then 0 (bound 20 s)"])
        i = r.get("injection")
        if i:
            rows.append(["injection", f"guardrail {i['guardrail']['allowed']} allowed; HBHC "
                         f"{i['hbhc']['allowed']} allowed / {i['hbhc']['denied']} denied", "20; 0 / 10"])
        c = r.get("cascade")
        if c:
            lv = c["level_max_s"]
            rows.append(["cascade", f"L1 {f(lv['1'],1)}, L2 {f(lv['2'],1)}, L3 {f(lv['3'],1)} s "
                         f"(all denied: {c['all_denied']})", "16.0, 16.0, 15.4 s (bound 20 s)"])
        t = r.get("theft")
        if t:
            rows.append(["theft", f"thief denied at {f(t['thief_denied_s'],1)} s "
                         f"({f(t['exposure_reduction_vs_3600s'],0)}× vs 3600 s)", "13.2 s ('295×'; 3600/13.2 = 273)"])
        s = r.get("stability")
        if s:
            rows.append(["stability", f"{s['success_pct']:.2f}% success over {s['duration_s']:g} s, "
                         f"auth P99 {s['auth_p99_ms']:.2f} ms", "100%, P99 50–95 ms"])
        S.append(md(rows, ["scenario", "ours", "paper"]))

    if m:
        S.append(f"\nMachine: {m['platform']}, {m['cpus']} CPUs, Python {m['python']}. "
                 "Paper: Apple M2, 8 GB, macOS.\n")
    out = os.path.join(RESULTS, "REPORT.md")
    with open(out, "w") as fh:
        fh.write("\n".join(S))
    print(f"[saved] {out}")


if __name__ == "__main__":
    main()
