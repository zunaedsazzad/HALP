#!/usr/bin/env bash
# The measurable part of NACRE next to HALP in one session, one core; results in ../results/bench-nacre. About 2 minutes.
# Run on an idle machine after ./setup.sh and ../vega/setup.sh (which builds HALP's login in Rust).
set -euo pipefail
cd "$(dirname "$(realpath "$0")")"
ROOT=$(realpath ../..); RES=$ROOT/evaluation/results/bench-nacre; export CORE=${CORE:-2}; mkdir -p "$RES/halp-one-core"
{ date -Is; cat /proc/loadavg; lscpu | grep 'Model name'; node -v; rustc --version; for r in zo0k sqisign-rs; do git -C vendor/$r rev-parse HEAD; done; } > "$RES/run.txt"
RAYON_NUM_THREADS=1 taskset -c "$CORE" target/release/nacre-floor "$RES/nacre-floor.json" "${RUNS:-15}"
../vega/target/release/halp-native "$ROOT/circuits/build/halp-auth.r1cs" "$ROOT/evaluation/results/bench-zkpromises/halp.wtns" 1 "$RES/halp-rust-t1.json"
cd "$ROOT/wallet-sdk"
RUNS=${RUNS:-15} BENCH_OUT_DIR="$RES/halp-one-core" taskset -c "$CORE" node --import ./bench-single-thread.mjs e2e-halp.mjs > "$RES/halp-one-core.log" 2>&1
{ date -Is; cat /proc/loadavg; } >> "$RES/run.txt"
