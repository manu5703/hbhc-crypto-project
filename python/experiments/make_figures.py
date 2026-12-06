"""Figures for docs/TUNING.md and slides, from results/exp12_tuning.json.

  pip install matplotlib && python experiments/make_figures.py

Writes PNG + SVG to results/figures/. Colours: the first two slots of the
validated categorical palette (blue, orange) plus a grey reference line;
every series is also direct-labelled, so identity never relies on colour.
"""
from __future__ import annotations

import json
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from common import RESULTS  # noqa: E402
from hbhc.tuning import deny_steady  # noqa: E402

BLUE, ORANGE, GREY = "#257de0", "#f47230", "#8a8a8a"
TEXT, TEXT2, GRID = "#191919", "#666666", "#e6e6e6"
OUT = os.path.join(RESULTS, "figures")


def style(ax, title, xlabel, ylabel):
    ax.set_title(title, loc="left", color=TEXT, fontsize=12, pad=12)
    ax.set_xlabel(xlabel, color=TEXT2)
    ax.set_ylabel(ylabel, color=TEXT2)
    ax.grid(True, which="major", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color("#bdbdbd")
    ax.tick_params(colors=TEXT2)


def save(fig, name):
    os.makedirs(OUT, exist_ok=True)
    for ext in ("png", "svg"):
        fig.savefig(os.path.join(OUT, f"{name}.{ext}"), dpi=200, bbox_inches="tight")
    plt.close(fig)
    print(f"[figure] {os.path.join(OUT, name)}.png")


def fig_bursts(data):
    """Denial rate vs burst length: one path with W_max = 30 s against two paths
    with W_max = 20 s, at the same 40 s bound and the same bandwidth."""
    bursts = [0.5 * 1.15 ** i for i in range(48)]          # 0.5 s .. ~360 s
    single = [deny_steady(0.1, 3, 1, 1, b, 10.0) for b in bursts]     # dh 10, A 3
    dual = [deny_steady(0.1, 1, 2, 1, b, 20.0) for b in bursts]       # dh 20, A 1
    iid = deny_steady(0.1, 3)
    pts = [(r["mean_burst_s"], r["warm_denied"] / r["warm_attempts"]) for r in data["bursty"]
           if r["max_age"] == 3 and r["paths"] == 1 and r["buffer"] == 1]

    fig, ax = plt.subplots(figsize=(8, 4.6))
    ax.plot(bursts, single, color=BLUE, linewidth=2)
    ax.plot(bursts, dual, color=ORANGE, linewidth=2, linestyle=(0, (6, 2)))
    ax.axhline(iid, color=GREY, linewidth=1.2, linestyle=":")
    ax.scatter([p[0] for p in pts], [p[1] for p in pts], s=48, color=BLUE, zorder=3,
               edgecolor="white", linewidth=2, marker="o")
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_ylim(3e-5, 0.2)
    style(ax, "Bursty loss breaks the i.i.d. estimate; a second path fixes it",
          "mean loss-burst length (s), 10% of time lost", "honest requests denied")
    x = bursts[-1]
    ax.annotate("1 path, Δh 10 s, W_max 30 s\n(paper default)", (x, single[-1]),
                xytext=(6, 0), textcoords="offset points", va="center", color=TEXT, fontsize=9)
    ax.annotate("2 paths, Δh 20 s, W_max 20 s", (x, dual[-1]), xytext=(6, 0),
                textcoords="offset points", va="center", color=TEXT, fontsize=9)
    ax.annotate("i.i.d. model: 0.01%", (bursts[0], iid), xytext=(0, 6), textcoords="offset points",
                color=TEXT2, fontsize=9)
    ax.annotate("simulated", (pts[0][0], pts[0][1]), xytext=(10, -4),
                textcoords="offset points", color=TEXT2, fontsize=9, va="top")
    ax.text(0, -0.2, "Both configurations: 40 s revocation bound, 16.8 B/s per child. "
            "Lines: model (hbhc/tuning.py); dots: exp12 simulation.",
            transform=ax.transAxes, color=TEXT2, fontsize=8.5)
    save(fig, "fig_bursty_loss")


def fig_buffer(data):
    rows = data["buffer_window"]
    n = [r["buffer"] for r in rows]
    w = [r["window_s"] for r in rows]
    fig, ax = plt.subplots(figsize=(6.4, 4))
    bars = ax.bar([str(x) for x in n], w, color=BLUE, width=0.55)
    for b, v in zip(bars, w):
        ax.annotate(f"{v:.0f} s", (b.get_x() + b.get_width() / 2, v), xytext=(0, 3),
                    textcoords="offset points", ha="center", color=TEXT, fontsize=9)
    bound = rows[0]["theorem1_bound_s"]
    ax.axhline(bound, color=GREY, linestyle=":", linewidth=1.2)
    style(ax, "Pre-sending N heartbeats stretches the revocation window",
          "heartbeats pre-sent per tick (buffer N)", "measured revocation window (s)")
    ax.text(0, -0.28, "Δh = 2 s, W_max = 6 s, revoked just after a tick. Window = W_max + N·Δh.\n"
            f"Dotted line: the paper's Theorem 1 bound, W_max + Δh = {bound:g} s.",
            transform=ax.transAxes, color=TEXT2, fontsize=8.5)
    save(fig, "fig_buffer_window")


def main():
    with open(os.path.join(RESULTS, "exp12_tuning.json")) as f:
        data = json.load(f)
    plt.rcParams.update({"font.family": "sans-serif", "font.size": 10})
    fig_bursts(data)
    fig_buffer(data)


if __name__ == "__main__":
    main()
