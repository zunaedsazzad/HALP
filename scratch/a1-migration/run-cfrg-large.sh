#!/usr/bin/env bash
# CFRG per-verifier pseudonyms at N = 3000 and 5000, one core (CPU 2), MSM variant, REPS=15 after 1 warm-up.
# Runs from a scratch copy whose dist/bbs-cfrg.js has MAX_MESSAGES = 8192; the repo keeps 1024.
set -u
OUT="$1"; mkdir -p "$OUT"
cd /home/zunaed/Desktop/research/Halp_system/scratch/a1-migration/cfrg-large
echo "start $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)" > "$OUT/machine.txt"
BENCH_NYM_WORKER=cfrg VARIANTS=msm NS=3000,5000 REPS=15 ISSUE_REPS=5 BENCH_OUT_DIR="$OUT" taskset -c 2 node bench-nym.mjs > "$OUT/cfrg-large.log" 2>&1
echo "exit $? end $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)" >> "$OUT/machine.txt"
