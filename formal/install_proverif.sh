#!/usr/bin/env bash
# Build ProVerif from source into formal/.tools/proverif (git-ignored).
# Needs OCaml (macOS: `brew install ocaml`; Debian/Ubuntu: `apt install ocaml`).
# The prebuilt-free route keeps the result independent of opam.
set -euo pipefail
VERSION=2.05
HERE="$(cd "$(dirname "$0")" && pwd)"
TOOLS="$HERE/.tools"
mkdir -p "$TOOLS"
cd "$TOOLS"
if [ ! -x "proverif$VERSION/proverif" ]; then
  curl -fsSLO "https://bblanche.gitlabpages.inria.fr/proverif/proverif$VERSION.tar.gz"
  tar xzf "proverif$VERSION.tar.gz"
  (cd "proverif$VERSION" && ./build -nointeract)
fi
ln -sf "proverif$VERSION/proverif" proverif
"$TOOLS/proverif" -help 2>&1 | head -1 || true
echo "ProVerif ready: $TOOLS/proverif"
