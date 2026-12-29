#!/usr/bin/env bash
# The whole HALP evaluation, one step at a time on one machine, into one directory (default evaluation/results).
#
#   suite/            the full test suite (correctness gate; the benchmarks run only if it passes)
#   bench-nym/        CFRG per-verifier pseudonyms, repo + msm, N = 1 … 1000, one core; and HALP (e2e-halp.mjs,
#                     15 logins) on one core and on all cores. Its halp-*/bench-results.json are the login numbers.
#   verifier-1core/   the website's checks, 50 runs (bench-verifier.mjs)
#   scale-1core/      login cost against the credential (bench-scale.mjs)
#   cfrg-large/       CFRG msm at N = 2000, 3000, 5000 (our library's 1024-message cap lifted in a temp copy)
#   cfrg-daily/       CFRG msm at N = sites × 31 and sites × 365, for 3, 10 and 12 sites
#   fab-gate/         builds of FAB's code (Rust) and circuits (circom), and their tests (gate for bench-fab)
#   bench-fab/        FAB in Rust (published, tuned, corrected; one core and all threads) and on HALP's stack (bench-fab.mjs)
#   zkpromises-gate/  builds of zk-promises' code (Rust), its circuits exported to snarkjs, and our tests (gate)
#   bench-zkpromises/ zk-promises in Rust (published, tuned; one core and all threads) and on snarkjs (bench-zkpromises.mjs)
#   tables/           RESULTS.md and halp-eval-tables.tex (gen-paper-tables.mjs)
#   figures/          fig_*.pdf/png (plot_figures.py)
#   machine.txt       machine, governor, load before and after each step, exit codes
#
# Usage: evaluation/run-all.sh [outdir]      Run on an idle machine; nothing else heavy at the same time.
set -u
ROOT=/home/zunaed/Desktop/research/Halp_system
OUT="$(realpath -m "${1:-$ROOT/evaluation/results}")"; CORE="${CORE:-2}"
mkdir -p "$OUT"/{verifier-1core,scale-1core,cfrg-large,cfrg-daily,fab-gate,zkpromises-gate}
log() { echo "$1 $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)" >> "$OUT/machine.txt"; }
: > "$OUT/machine.txt"
{ echo "kernel $(uname -r)"; echo "node $(node --version)"; grep -m1 'model name' /proc/cpuinfo; echo "logical CPUs $(nproc)";
  echo "governor cpu$CORE $(cat /sys/devices/system/cpu/cpu$CORE/cpufreq/scaling_governor 2>/dev/null)";
  echo "git $(git -C "$ROOT" rev-parse --short HEAD) (working tree $(git -C "$ROOT" status --porcelain | wc -l) changed files)"; } >> "$OUT/machine.txt"
cd "$ROOT/wallet-sdk"

log "suite start"
JOBS=3 "$ROOT/evaluation/run-suite.sh" "$OUT/suite"; log "suite exit $?"
grep -q "failed: 0" "$OUT/suite/summary.txt" || { echo "test suite failed; see $OUT/suite" | tee -a "$OUT/machine.txt"; exit 1; }

# FAB: fetch and patch (needs the network the first time only), build, test. Everything is built before anything is measured.
FAB="$ROOT/evaluation/fab"; G="$OUT/fab-gate"
{ "$FAB/setup.sh" && cd "$FAB/native" && cargo build --release --locked && RUSTFLAGS="-C target-cpu=native" cargo build --release --locked --target-dir target/native; } > "$G/build.log" 2>&1 \
  && cargo test --release --locked --test fab -- --nocapture > "$G/rust-tests.log" 2>&1 \
  && node "$FAB/circom/build.mjs" > "$G/circom-build.log" 2>&1 && node "$FAB/circom/test.mjs" > "$G/circom-tests.log" 2>&1
S=$?; log "fab-gate exit $S"; [ $S -eq 0 ] || { echo "FAB build or tests failed; see $G" | tee -a "$OUT/machine.txt"; exit 1; }

# zk-promises: the same.
Z="$ROOT/evaluation/zkpromises"; G="$OUT/zkpromises-gate"
{ "$Z/setup.sh" && cd "$Z/native" && cargo build --release --locked && RUSTFLAGS="-C target-cpu=native" cargo build --release --locked --target-dir target/native; } > "$G/build.log" 2>&1 \
  && cargo test --release --locked --test published -- --nocapture > "$G/rust-tests.log" 2>&1 && node "$Z/snark/build.mjs" > "$G/snark-build.log" 2>&1
S=$?; log "zkpromises-gate exit $S"; [ $S -eq 0 ] || { echo "zk-promises build or tests failed; see $G" | tee -a "$OUT/machine.txt"; exit 1; }
cd "$ROOT/wallet-sdk"

PIN=(taskset -c "$CORE" node --import ./bench-single-thread.mjs)
CORE="$CORE" REPS=15 ISSUE_REPS=5 BENCH_OUT_DIR="$OUT/bench-nym" node bench-nym.mjs > "$OUT/bench-nym.stdout.log" 2>&1; log "bench-nym exit $?"
RUNS=50 BENCH_OUT_DIR="$OUT/verifier-1core" "${PIN[@]}" bench-verifier.mjs > "$OUT/verifier-1core/run.log" 2>&1; log "verifier-1core exit $?"
REPS=10 BENCH_OUT_DIR="$OUT/scale-1core" "${PIN[@]}" bench-scale.mjs > "$OUT/scale-1core/run.log" 2>&1; log "scale-1core exit $?"
export BENCH_NYM_WORKER=cfrg VARIANTS=msm CFRG_MAX_MESSAGES=8192 REPS=15 ISSUE_REPS=5
NS=2000,3000,5000 BENCH_OUT_DIR="$OUT/cfrg-large" taskset -c "$CORE" node bench-nym.mjs > "$OUT/cfrg-large/run.log" 2>&1; log "cfrg-large exit $?"
NS=93,310,372,1095,3650,4380 BENCH_OUT_DIR="$OUT/cfrg-daily" taskset -c "$CORE" node bench-nym.mjs > "$OUT/cfrg-daily/run.log" 2>&1; log "cfrg-daily exit $?"
unset BENCH_NYM_WORKER VARIANTS CFRG_MAX_MESSAGES NS

CORE="$CORE" BENCH_OUT_DIR="$OUT/bench-fab" node bench-fab.mjs > "$OUT/bench-fab.log" 2>&1; log "bench-fab exit $?"
CORE="$CORE" BENCH_OUT_DIR="$OUT/bench-zkpromises" node bench-zkpromises.mjs > "$OUT/bench-zkpromises.log" 2>&1; log "bench-zkpromises exit $?"

node gen-paper-tables.mjs "$OUT" > "$OUT/tables.log" 2>&1; log "tables exit $?"
python3 "$ROOT/evaluation/plot_figures.py" "$OUT" > "$OUT/figures.log" 2>&1; log "figures exit $?"
log "end"
