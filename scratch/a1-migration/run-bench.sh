#!/usr/bin/env bash
# Benchmarks, one at a time: e2e (12 threads, RUNS=15), then bench-nym (CFRG vs HALP, core 2, REPS=15).
# Usage: run-bench.sh <outdir>
set -u
OUT="$1"; mkdir -p "$OUT/e2e-12threads" "$OUT/bench-nym"
cd /home/zunaed/Desktop/research/Halp_system/wallet-sdk
{ echo "start $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)"; } > "$OUT/machine.txt"
RUNS=15 BENCH_OUT_DIR="$OUT/e2e-12threads" node e2e-halp.mjs > "$OUT/e2e-12threads/e2e-halp.log" 2>&1; echo "e2e exit $?" >> "$OUT/machine.txt"
echo "after e2e $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)" >> "$OUT/machine.txt"
CORE=2 REPS=15 BENCH_OUT_DIR="$OUT/bench-nym" node bench-nym.mjs > "$OUT/bench-nym/bench-nym.stdout.log" 2>&1; echo "bench-nym exit $?" >> "$OUT/machine.txt"
echo "end $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)" >> "$OUT/machine.txt"
