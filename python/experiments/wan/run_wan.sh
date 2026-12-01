#!/usr/bin/env bash
# Table 12 scenarios. Requires Docker with the compose plugin.
# The paper does not give its netem commands. We apply the scenario's delay
# and loss as netem on the client container's egress (eth0), so the added
# round-trip time equals the stated delay and loss applies to requests.
set -euo pipefail
cd "$(dirname "$0")"
N=${N:-20000}
OUT=${OUT:-../../../results/exp12_wan.txt}
docker compose up -d --build
trap 'docker compose down' EXIT
sleep 2
run() {  # name delay_ms loss_pct concurrency
  local name=$1 delay=$2 loss=$3 c=$4
  docker compose exec -T client tc qdisc del dev eth0 root 2>/dev/null || true
  if [ "$delay" != "0" ] || [ "$loss" != "0" ]; then
    docker compose exec -T client tc qdisc add dev eth0 root netem delay "${delay}ms" loss "${loss}%"
  fi
  echo "== $name delay=${delay}ms loss=${loss}% C=$c" | tee -a "$OUT"
  docker compose exec -T client /app/hbhc-load --url http://server:8080/bench/auth \
      -n "$N" -c "$c" --json --timeout 30 | tee -a "$OUT"
}
: > "$OUT"
run baseline        0   0   100
run same-region     1   0   100
run cross-region    50  0.1 100
run cross-continent 150 0.5 100
run degraded        200 2   100
run cross-region    50  0.1 500
run cross-continent 150 0.5 500
# 5 s full partition in the middle of a run: requests during it time out, the
# server must keep serving afterwards with no connection-state corruption.
echo "== partition 5s C=100" | tee -a "$OUT"
docker compose exec -T client tc qdisc del dev eth0 root 2>/dev/null || true
( sleep 3; docker compose exec -T client tc qdisc add dev eth0 root netem loss 100%; sleep 5;
  docker compose exec -T client tc qdisc del dev eth0 root ) &
docker compose exec -T client /app/hbhc-load --url http://server:8080/bench/auth \
    -n "$N" -c 100 --json --timeout 30 | tee -a "$OUT"
wait
echo "== after partition" | tee -a "$OUT"
docker compose exec -T client /app/hbhc-load --url http://server:8080/bench/auth \
    -n 2000 -c 100 --json | tee -a "$OUT"
