#!/usr/bin/env bash
# SyRA (the authors' code) next to HALP in one session; results in ../results/bench-syra. About 25 minutes, most of it 150-of-300.
# Run on an idle machine after ./setup.sh and ../vega/setup.sh (which builds HALP's login in Rust).
#   ./bench.sh          everything
#   ./bench.sh quick    without 150-of-300
set -euo pipefail
cd "$(dirname "$(realpath "$0")")"
ROOT=$(realpath ../..); RES=$ROOT/evaluation/results/bench-syra; export CORE=${CORE:-2}; mkdir -p "$RES/halp-one-core"
B=target/release/syra-bench
{ date -Is; cat /proc/loadavg; lscpu | grep 'Model name'; node -v; rustc --version; git -C vendor/dock-crypto rev-parse HEAD; } > "$RES/run.txt"
# a signature ("login"): one core, and all 12 threads
for t in 1 12; do $B login $t "$RES/syra-login-t$t.json"; done
# threshold issuance, t = n/2 as in the paper's Fig. 11, all issuers simulated in one process on one core
# (with 12 threads the authors' code is about 5 times slower: many small rayon tasks)
SIZES="5:10:10 15:30:10 30:60:5 50:100:3 70:140:3"; [ "${1:-}" = quick ] || SIZES="$SIZES 150:300:2"
for x in $SIZES; do IFS=: read -r t n it <<< "$x"; $B issue "$t" "$n" "$it" known 1 "$RES/syra-issue-$t-$n-known.json"; done
for x in 15:30:5 50:100:2; do IFS=: read -r t n it <<< "$x"; $B issue "$t" "$n" "$it" shared 1 "$RES/syra-issue-$t-$n-shared.json"; done
# HALP: whole login in Rust (benchmark, not the product), then the wallet SDK in JavaScript (the product), one core
for t in 1 12; do ../vega/target/release/halp-native "$ROOT/circuits/build/halp-auth.r1cs" "$ROOT/evaluation/results/bench-zkpromises/halp.wtns" $t "$RES/halp-rust-t$t.json"; done
cd "$ROOT/wallet-sdk"
RUNS=${RUNS:-15} BENCH_OUT_DIR="$RES/halp-one-core" taskset -c "$CORE" node --import ./bench-single-thread.mjs e2e-halp.mjs > "$RES/halp-one-core.log" 2>&1
{ date -Is; cat /proc/loadavg; } >> "$RES/run.txt"
