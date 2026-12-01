"""Sec. 6.2.9 / Table 11 / Appendix C: concurrent HTTP verification on localhost.

Each request to POST /bench/auth runs the paper's full flow server-side
(heartbeat generation + proof creation + verification).
Servers:  Python  = FastAPI + uvicorn (1 worker)   rust/ = actix-web (multi-threaded)
Clients:  the paper used Apache Bench for Rust and async httpx for Python.
          We use async httpx for Python and rust/hbhc-load (an ab-style load
          generator: N requests, C concurrent, keep-alive on/off) for Rust; if
          `ab` is installed it is used too.

  python experiments/exp11_http.py                       # python server
  python experiments/exp11_http.py --rust ../rust/target/release
"""
from __future__ import annotations

import argparse
import asyncio
import os
import shutil
import socket
import subprocess
import sys
import time

from common import HERE, percentile, save, table
import paper_values as PV


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_up(port: int, timeout: float = 30.0) -> None:
    t = time.time()
    while time.time() - t < timeout:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("server did not start")


async def httpx_load(url: str, n: int, c: int) -> dict:
    import httpx
    lat: list[float] = []
    errors = 0
    sem_count = iter(range(n))
    limits = httpx.Limits(max_connections=c, max_keepalive_connections=c)
    async with httpx.AsyncClient(limits=limits, timeout=60.0, trust_env=False) as client:
        async def worker():
            nonlocal errors
            for _ in sem_count:
                t = time.perf_counter()
                try:
                    r = await client.post(url)
                    ok = r.status_code == 200 and r.json().get("ok")
                except Exception:
                    ok = False
                lat.append((time.perf_counter() - t) * 1000)
                errors += not ok
        t0 = time.perf_counter()
        await asyncio.gather(*(worker() for _ in range(c)))
        wall = time.perf_counter() - t0
    return {"n": n, "c": c, "mean_ms": sum(lat) / len(lat), "p99_ms": percentile(lat, 99),
            "rps": n / wall, "errors": errors}


def rust_load(binary: str, url: str, n: int, c: int, keepalive: bool) -> dict:
    out = subprocess.run([binary, "--url", url, "-n", str(n), "-c", str(c), "--json"]
                         + ([] if keepalive else ["--no-keepalive"]),
                         capture_output=True, text=True, check=True)
    import json
    return json.loads(out.stdout.strip().splitlines()[-1])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rust", help="directory with hbhc-server and hbhc-load binaries")
    ap.add_argument("--python-n", type=int, default=1000)
    ap.add_argument("--rust-n", type=int, default=50000)
    ap.add_argument("--skip-python", action="store_true")
    a = ap.parse_args()
    res, rows = {"python": {}, "rust": {}}, []
    env = dict(os.environ, NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")

    if not a.skip_python:
        port = free_port()
        srv = subprocess.Popen([sys.executable, "-m", "uvicorn", "hbhc.server:app", "--port", str(port),
                                "--log-level", "warning", "--no-access-log"],
                               cwd=os.path.join(HERE, ".."), env=env)
        try:
            wait_up(port)
            url = f"http://127.0.0.1:{port}/bench/auth"
            asyncio.run(httpx_load(url, 50, 5))                         # warm-up
            for c in [1, 10, 100]:
                r = asyncio.run(httpx_load(url, a.python_n, c))
                res["python"][c] = r
                pm = PV.TABLE11_HTTP[c]["python"]
                rows.append([c, "Python", f"{r['mean_ms']:.2f}", f"{r['p99_ms']:.2f}", f"{r['rps']:.0f}",
                             r["errors"], f"{pm[0]} / {pm[1]} / {pm[2]}"])
                print(rows[-1], flush=True)
        finally:
            srv.terminate()
            srv.wait()

    if a.rust:
        server = os.path.join(a.rust, "hbhc-server")
        load = os.path.join(a.rust, "hbhc-load")
        port = free_port()
        srv = subprocess.Popen([server, "--port", str(port)], env=env)
        try:
            wait_up(port)
            url = f"http://127.0.0.1:{port}/bench/auth"
            rust_load(load, url, 2000, 10, True)
            for c in [1, 10, 100, 500, 1000]:
                for ka in (True, False):
                    r = rust_load(load, url, a.rust_n if c > 1 else a.rust_n // 5, c, ka)
                    res["rust"][f"{c}{'' if ka else '_noka'}"] = r
                    pm = PV.TABLE11_HTTP[c]["rust"]
                    rows.append([c, f"Rust ({'keep-alive' if ka else 'new conn/req'})",
                                 f"{r['mean_ms']:.2f}", f"{r['p99_ms']:.2f}", f"{r['rps']:.0f}",
                                 r["errors"], f"{pm[0]} / {pm[1]} / {pm[2]}"])
                    print(rows[-1], flush=True)
            if shutil.which("ab"):
                for c in [100, 1000]:
                    o = subprocess.run(["ab", "-q", "-n", str(a.rust_n), "-c", str(c), "-m", "POST", url],
                                       capture_output=True, text=True)
                    res["rust"][f"ab_{c}"] = o.stdout
        finally:
            srv.terminate()
            srv.wait()

    table(rows, ["C", "impl", "mean ms", "P99 ms", "rps", "errors", "paper mean / P99 / rps"])
    save("exp11_http", {"cpus": os.cpu_count(), **res})


if __name__ == "__main__":
    main()
