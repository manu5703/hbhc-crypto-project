#!/usr/bin/env bash
# Reproduce everything. Results land in results/*.json; logs in results/logs/.
# Run on an otherwise idle machine: latency/throughput numbers are CPU-sensitive.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
export HBHC_RESULTS="$ROOT/results"
mkdir -p "$HBHC_RESULTS/logs"
cd "$ROOT/python"
pip install -q -r requirements.txt
python -m pytest -q tests
python examples/attacks_demo.py | tee "$HBHC_RESULTS/attacks_demo_output.txt"   # improvements: before/after
python -m hbhc.vectors > "$ROOT/docs/test_vectors.json"
( cd "$ROOT/rust" && cargo build --release && cargo test --release --lib \
  && ./target/release/hbhc-vectors ../docs/test_vectors.json )
cd experiments
run() { echo "== $1"; mkdir -p "$HBHC_RESULTS/logs/$(dirname "$1")"; python "$@" 2>&1 | tee "$HBHC_RESULTS/logs/${1%.py}.log"; }
run exp02_partition.py
run exp04_bandwidth.py
run exp10_sequence.py
run exp08_clock_skew.py
run exp06_edge_cases.py
run exp07_fprr.py
run exp09_gossip.py
run exp01_zombie_window.py          # ~1 min real time + simulation
run exp03_latency.py
run exp05_scalability.py
"$ROOT/rust/target/release/hbhc-bench" --json "$HBHC_RESULTS/rust_bench.json" | tee "$HBHC_RESULTS/logs/rust_bench.log"
run exp11_http.py --rust "$ROOT/rust/target/release"
run llm/swarm.py --scenario all     # ~12 min real time, mock LLM
python make_report.py
if [ -f "$ROOT/zk/build/hbhc_d1.vkey.json" ]; then      # Fix 7 (after zk/setup.sh)
  ( cd "$ROOT/zk" && node zk_demo.js --json "$HBHC_RESULTS/zk_fix7.json" 2>/dev/null | tee "$HBHC_RESULTS/zk_demo_output.txt" )
fi
echo "WAN (Table 12) needs Docker: python/experiments/wan/run_wan.sh"
