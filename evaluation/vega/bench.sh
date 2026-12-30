#!/usr/bin/env bash
# Vega (our reconstruction of its circuit, the authors' prover) next to HALP in one session. About 2 minutes.
#   ./bench.sh [name]          on an idle machine, after setup.sh; writes a NEW folder ../results/bench-vega/<name>
#   ./bench.sh authors <name>  the authors' own SHA-256 benchmark, unmodified, 2048 bytes; about 2 minutes; into that folder
# The files directly in ../results/bench-vega are the first run (2026-12-30, HALP in Rust without the circuit witness).
set -euo pipefail
cd "$(dirname "$(realpath "$0")")"
ROOT=$(realpath ../..); export CORE=${CORE:-2}; BASE=$ROOT/evaluation/results/bench-vega
if [ "${1:-}" = authors ]; then
  RES=$BASE/${2:?name of the results folder}; mkdir -p "$RES"; [ ! -e "$RES/authors-sha256-bench.txt" ] || { echo "already there"; exit 1; }
  B=$(realpath "$(ls -t target/release/build/vega-prover/*/out/sha256_vega_mc_zkp-* | grep -v '\.d$' | head -1)")
  cd vendor/vega-prover
  { BENCH_THREADS=1 taskset -c "$CORE" "$B" --bench '/2048/t1$'; BENCH_THREADS=12 "$B" --bench '/2048/t12$'; } 2>&1 | tee "$RES/authors-sha256-bench.txt" | grep -E 'time:|proof_size'
  exit
fi
RES=$BASE/${1:-$(date +%F-%H%M)}; [ ! -e "$RES" ] || { echo "$RES exists; results are never overwritten"; exit 1; }
VEC=$(mktemp -d); trap 'rm -rf "$VEC"' EXIT
mkdir -p "$RES"/{halp-one-core,halp-all-cores}
{ date -Is; cat /proc/loadavg; lscpu | grep 'Model name'; node -v; rustc --version; git -C vendor/vega-prover rev-parse HEAD; } > "$RES/run.txt"
V=target/release/vega-bench; N=$PWD/target/release/halp-native; R1CS=$ROOT/circuits/build/halp-auth.r1cs; W=$ROOT/evaluation/results/bench-zkpromises/halp.wtns
for b in 32 16; do for t in 1 4 12; do $V $b $t "$RES/vega-$b-t$t.json"; done; done
$V memory | tee "$RES/vega-memory.json"
$V key "$VEC/pk.bin"; ./key-parts.py "$VEC/pk.bin" "$RES/vega-key-parts.json"
# HALP in Rust (benchmark prototype): first the witness against the JavaScript, then its circuit alone, then a login
node halp-native/js-vectors.mjs "$VEC" 20; $N check "$R1CS" "$VEC" | tee "$RES/halp-witness-check.txt"
REPS=9 "$ROOT/evaluation/zkpromises/native/target/native/release/zkp-bench" halp "$R1CS" "$W" "$RES/halp-rust-snark.json"
for t in 1 12; do $N "$R1CS" "$W" $t "$RES/halp-rust-t$t.json"; done
# HALP as it is built today: wallet-sdk
cd "$ROOT/wallet-sdk"
RUNS=15 BENCH_OUT_DIR="$RES/halp-one-core" /usr/bin/time -f 'peak %M kB' taskset -c "$CORE" node --import ./bench-single-thread.mjs e2e-halp.mjs > "$RES/halp-one-core.txt" 2>&1; grep "^peak" "$RES/halp-one-core.txt" >> "$RES/run.txt"
RUNS=15 BENCH_OUT_DIR="$RES/halp-all-cores" node e2e-halp.mjs > "$RES/halp-all-cores.txt" 2>&1
{ date -Is; cat /proc/loadavg; } >> "$RES/run.txt"
