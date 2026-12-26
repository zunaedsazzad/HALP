#!/usr/bin/env bash
# Full test suite (HALP_SYSTEM_OVERVIEW.md §9) → $1/{tsc.log, ts-tests.log, mjs-tests.log, summary.txt}
set -u
OUT="$1"; mkdir -p "$OUT"
cd /home/zunaed/Desktop/research/Halp_system/wallet-sdk
npm run build > "$OUT/build.log" 2>&1 || { echo "BUILD FAILED" > "$OUT/summary.txt"; exit 1; }
npx tsc -p tsconfig.test.json > "$OUT/tsc.log" 2>&1 || echo "tsc test build failed" >> "$OUT/summary.txt"
: > "$OUT/ts-tests.log"; : > "$OUT/mjs-tests.log"
pass=0; fail=0; failed=()
for t in _tbuild/test/*.test.js; do
  echo "=== $t" >> "$OUT/ts-tests.log"
  if node "$t" >> "$OUT/ts-tests.log" 2>&1; then pass=$((pass+1)); else fail=$((fail+1)); failed+=("$t"); fi
done
rm -rf _tbuild
for t in test/*.test.mjs; do
  echo "=== $t" >> "$OUT/mjs-tests.log"
  if node "$t" >> "$OUT/mjs-tests.log" 2>&1; then pass=$((pass+1)); else fail=$((fail+1)); failed+=("$t"); fi
done
{ echo "files passed: $pass  failed: $fail"; for f in "${failed[@]}"; do echo "FAILED $f"; done; } >> "$OUT/summary.txt"
