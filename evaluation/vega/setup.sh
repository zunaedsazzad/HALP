#!/usr/bin/env bash
# Fetches the authors' prover (github.com/microsoft/vega-prover) at a pinned commit, builds it and our circuit, and tests
# our circuit. vendor/ and target/ are git-ignored. About 3 minutes the first time.
set -euo pipefail
cd "$(dirname "$(realpath "$0")")"
COMMIT=d983f09
[ -d vendor/vega-prover ] || git clone -q https://github.com/microsoft/vega-prover vendor/vega-prover
git -C vendor/vega-prover checkout -q "$COMMIT"
[ -z "$(git -C vendor/vega-prover status --porcelain)" ] || { echo "vendor/vega-prover was modified"; exit 1; }
export CARGO_TARGET_DIR=$PWD/target RUSTFLAGS="-C target-cpu=native"
(cd native && cargo test --profile quick && cargo build --release)
(cd halp-native && cargo build --release) # needs ../zkpromises/setup.sh once: it uses that reader for circom files
(cd vendor/vega-prover && cargo bench --no-run --bench sha256_vega_mc_zkp)
# HALP's circuit witness in Rust against the JavaScript wallet's code, on 20 inputs
VEC=$(mktemp -d); trap 'rm -rf "$VEC"' EXIT
node halp-native/js-vectors.mjs "$VEC" 20 && target/release/halp-native check ../../circuits/build/halp-auth.r1cs "$VEC"
