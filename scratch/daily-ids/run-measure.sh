#!/usr/bin/env bash
# Measurements for docs/daily-ids.md: one benchmark at a time, 15 runs after 1 warm-up. → $1
#   halp-1core, halp-12threads   e2e-halp.mjs: permanent and daily logins, alternating
#   cfrg-month   CFRG per-verifier pseudonyms, MSM, one core, N = sites × 31   (3, 10, 12 sites)
#   cfrg-year    the same, N = sites × 365. From cfrg-large/ (dist with MAX_MESSAGES = 8192; the repo keeps 1024)
set -u
HERE=/home/zunaed/Desktop/research/Halp_system/scratch/daily-ids
OUT="$(realpath -m "$1")"; mkdir -p "$OUT"/{halp-1core,halp-12threads,cfrg-month,cfrg-year}
log() { echo "$1 $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)" >> "$OUT/machine.txt"; }
: > "$OUT/machine.txt"; { uname -r; node --version; cat /sys/devices/system/cpu/cpu2/cpufreq/scaling_governor; } >> "$OUT/machine.txt"
cd "$HERE/../../wallet-sdk"
# The CFRG copy: today's dist with a higher message cap, and the A1 bench script (it knows VARIANTS=msm). Not in git.
[ -d "$HERE/cfrg-large/dist" ] || { mkdir -p "$HERE/cfrg-large"; cp -r dist "$HERE/cfrg-large/dist"; sed -i 's/exports.MAX_MESSAGES = 1024;/exports.MAX_MESSAGES = 8192;/' "$HERE/cfrg-large/dist/bbs-cfrg.js"; }
[ -e "$HERE/cfrg-large/node_modules" ] || ln -s "$PWD/node_modules" "$HERE/cfrg-large/node_modules"
log "start"
RUNS=15 BENCH_OUT_DIR="$OUT/halp-1core" taskset -c 2 node --import ./bench-single-thread.mjs e2e-halp.mjs > "$OUT/halp-1core/e2e.log" 2>&1; log "halp-1core exit $?"
RUNS=15 BENCH_OUT_DIR="$OUT/halp-12threads" node e2e-halp.mjs > "$OUT/halp-12threads/e2e.log" 2>&1; log "halp-12threads exit $?"
cd "$HERE/cfrg-large"
export BENCH_NYM_WORKER=cfrg VARIANTS=msm REPS=15 ISSUE_REPS=5
NS=93,310,372 BENCH_OUT_DIR="$OUT/cfrg-month" taskset -c 2 node bench-nym.mjs > "$OUT/cfrg-month/cfrg.log" 2>&1; log "cfrg-month exit $?"
NS=1095,3650,4380 BENCH_OUT_DIR="$OUT/cfrg-year" taskset -c 2 node bench-nym.mjs > "$OUT/cfrg-year/cfrg.log" 2>&1; log "cfrg-year exit $?"
log "end"
