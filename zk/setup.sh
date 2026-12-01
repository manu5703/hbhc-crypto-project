#!/usr/bin/env bash
# Build the Fix 7 prototype: compile circuits (depths 1-3), run a LOCAL Groth16
# trusted setup, export verification keys. A local setup is fine for a prototype;
# a deployment would use a public multi-party ceremony.
set -euo pipefail
cd "$(dirname "$0")"
npm install --silent
command -v circom >/dev/null || cargo install --git https://github.com/iden3/circom --tag v2.2.2 circom
SN=./node_modules/.bin/snarkjs
mkdir -p build
for D in 1 2 3; do
  printf 'pragma circom 2.1.6;\ninclude "hbhc_chain.circom";\ncomponent main {public [rootSx, rootSy, nowEpoch, actionMask, challenge]} = HbhcChain(%d, 16, 3);\n' "$D" > "circuits/hbhc_d$D.circom"
  circom "circuits/hbhc_d$D.circom" --r1cs --wasm --sym -o build
done
if [ ! -f build/pot16_final.ptau ]; then
  $SN powersoftau new bn128 16 build/pot16_0000.ptau
  $SN powersoftau contribute build/pot16_0000.ptau build/pot16_0001.ptau --name=local -e="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" </dev/null
  $SN powersoftau prepare phase2 build/pot16_0001.ptau build/pot16_final.ptau
fi
for D in 1 2 3; do
  $SN groth16 setup "build/hbhc_d$D.r1cs" build/pot16_final.ptau "build/hbhc_d${D}_0.zkey"
  $SN zkey contribute "build/hbhc_d${D}_0.zkey" "build/hbhc_d$D.zkey" --name=local -e="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  $SN zkey export verificationkey "build/hbhc_d$D.zkey" "build/hbhc_d$D.vkey.json"
  rm -f "build/hbhc_d${D}_0.zkey"
done
echo "ZK build ready in zk/build"
