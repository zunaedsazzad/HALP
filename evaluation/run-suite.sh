#!/usr/bin/env bash
# Full test suite (HALP_SYSTEM_OVERVIEW.md §9), the correctness gate before any benchmark. → $1/{build,tsc,ts-tests,mjs-tests}.log, summary.txt
# Every test file runs, each in its own process; $JOBS (default 3) at a time. Safe because each file
# writes only to its own mkdtemp directory and listens on port 0. The baseline ran one at a time.
set -u
OUT="$(realpath -m "$1")"; JOBS="${JOBS:-3}"; mkdir -p "$OUT/files"; rm -f "$OUT"/files/* "$OUT/summary.txt"
cd /home/zunaed/Desktop/research/Halp_system/wallet-sdk
npm run build > "$OUT/build.log" 2>&1 || { echo "BUILD FAILED" > "$OUT/summary.txt"; exit 1; }
npx tsc -p tsconfig.test.json > "$OUT/tsc.log" 2>&1 || echo "tsc test build failed" >> "$OUT/summary.txt"
one() { local n; n="$(basename "$2")"; s=$(date +%s.%N); node "$2" > "$1/files/$n.log" 2>&1; echo "$? $2 $(printf %.1f "$(echo "$(date +%s.%N) - $s" | bc)")s" > "$1/files/$n.exit"; }
export -f one
printf '%s\n' _tbuild/test/bbs-pseudonym.test.js $(ls _tbuild/test/*.test.js | grep -v bbs-pseudonym) test/*.test.mjs | xargs -P "$JOBS" -I{} bash -c 'one "$0" "$1"' "$OUT" {}
rm -rf _tbuild
for k in js:ts-tests mjs:mjs-tests; do : > "$OUT/${k#*:}.log"; for f in "$OUT"/files/*.test.${k%%:*}.log; do { echo "=== $(basename "$f" .log)"; cat "$f"; } >> "$OUT/${k#*:}.log"; done; done
cat "$OUT"/files/*.exit | awk '{ if ($1==0) p++; else { f++; bad=bad "FAILED " $2 "\n" } } END { printf "files passed: %d  failed: %d\n%s", p, f, bad }' >> "$OUT/summary.txt"
grep -c "^  ✓ " "$OUT"/files/*.log | sed 's#.*/##; s#\.log:# #' | sort > "$OUT/checks.txt"
awk '{s+=$2} END {print "✓ lines: " s}' "$OUT/checks.txt" >> "$OUT/summary.txt"
