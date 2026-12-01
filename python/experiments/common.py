"""Shared helpers for experiments."""
from __future__ import annotations

import json
import os
import platform
import statistics
import sys
import time
from typing import Callable

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
RESULTS = os.environ.get("HBHC_RESULTS", os.path.join(HERE, "..", "..", "results"))


def percentile(xs: list[float], q: float) -> float:
    if not xs:
        return float("nan")
    s = sorted(xs)
    k = (len(s) - 1) * q / 100.0
    f = int(k)
    c = min(f + 1, len(s) - 1)
    return s[f] + (s[c] - s[f]) * (k - f)


def summarize(xs: list[float]) -> dict:
    return {"n": len(xs), "mean": statistics.fmean(xs), "p50": percentile(xs, 50),
            "p99": percentile(xs, 99), "min": min(xs), "max": max(xs),
            "stdev": statistics.pstdev(xs) if len(xs) > 1 else 0.0}


def time_op(fn: Callable[[], object], iters: int = 100, warmup: int = 10) -> list[float]:
    """Wall-clock milliseconds per call."""
    for _ in range(warmup):
        fn()
    out = []
    for _ in range(iters):
        t = time.perf_counter()
        fn()
        out.append((time.perf_counter() - t) * 1000.0)
    return out


def machine() -> dict:
    return {"python": sys.version.split()[0], "platform": platform.platform(),
            "processor": platform.processor() or platform.machine(), "cpus": os.cpu_count()}


def save(name: str, data: dict) -> str:
    os.makedirs(RESULTS, exist_ok=True)
    data = {"experiment": name, "machine": machine(), "time": time.strftime("%Y-%m-%dT%H:%M:%S"), **data}
    path = os.path.join(RESULTS, f"{name}.json")
    with open(path, "w") as f:
        json.dump(data, f, indent=2, default=str)
    print(f"[saved] {path}")
    return path


def table(rows: list[list], header: list[str]) -> str:
    cols = [header] + [[str(c) for c in r] for r in rows]
    w = [max(len(r[i]) for r in cols) for i in range(len(header))]
    line = lambda r: "| " + " | ".join(str(c).ljust(w[i]) for i, c in enumerate(r)) + " |"
    out = [line(header), "|" + "|".join("-" * (x + 2) for x in w) + "|"]
    out += [line(r) for r in cols[1:]]
    s = "\n".join(out)
    print(s)
    return s
