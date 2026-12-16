#!/usr/bin/env bash
# build.sh — compile every circuit variant of the BLS12-381 port study into BUILD_DIR.
#
#   bls-t2-5    the port (halp-auth-bls12381.circom + circomlib-bls12381/, Poseidon widths 2..5)
#   bls-t2-17   the port with Poseidon constants for widths 2..17 (same coverage as circomlib)
#   bn-t2-5     the SHIPPED circuit, unmodified circomlib, BN254 constants trimmed to widths 2..5
#   (bn-t2-17   = the shipped build, circuits/build/halp-auth_js — not rebuilt here)
#   nocommit    the port minus the in-circuit commitment (halp-auth-bls12381-nocommit.circom)
#   fw/*        the field-width unit-test circuits (field-width-tests.mjs)
#
# Needs only circom 2.2.3 and node; nothing is downloaded. Usage:
#   BUILD_DIR=/some/dir bash scratch/bls12381-legb-port-2026-12-13/build.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
B="${BUILD_DIR:-/tmp/claude-1000/s/887796205823/scratchpad/legb-port/build}"
CL="$REPO/circuits/node_modules/circomlib/circuits"
mkdir -p "$B"

node "$HERE/poseidon-params.mjs"     # writes circomlib-bls12381/.../poseidon_constants.circom (t=2..5)
node "$HERE/jubjub-gens.mjs" >/dev/null

# bls-t2-5
circom "$HERE/halp-auth-bls12381.circom" --r1cs --wasm --sym --prime bls12381 -o "$B" -l "$HERE/circomlib-bls12381"

# bls-t2-17
rm -rf "$B/ov-bls-t2-17" && mkdir -p "$B/ov-bls-t2-17" && cp -r "$HERE/circomlib-bls12381/circomlib" "$B/ov-bls-t2-17/"
node "$HERE/gen-constants.mjs" bls12381 2 17 "$B/ov-bls-t2-17/circomlib/circuits/poseidon_constants.circom"
mkdir -p "$B/bls-t2-17"
circom "$HERE/halp-auth-bls12381.circom" --r1cs --wasm --prime bls12381 -o "$B/bls-t2-17" -l "$B/ov-bls-t2-17"

# bn-t2-5
rm -rf "$B/ov-bn-t2-5" && mkdir -p "$B/ov-bn-t2-5/circomlib/circuits"
for f in poseidon.circom comparators.circom bitify.circom aliascheck.circom compconstant.circom binsum.circom \
         mux1.circom mux3.circom babyjub.circom escalarmulfix.circom montgomery.circom; do
  cp "$CL/$f" "$B/ov-bn-t2-5/circomlib/circuits/$f"
done
node "$HERE/gen-constants.mjs" bn254 2 5 "$B/ov-bn-t2-5/circomlib/circuits/poseidon_constants.circom"
mkdir -p "$B/bn-t2-5"
circom "$REPO/circuits/halp-auth.circom" --r1cs --wasm -o "$B/bn-t2-5" -l "$B/ov-bn-t2-5"

# nocommit: the port without the in-circuit Jubjub commitment (LegoGroth16 sizing only)
mkdir -p "$B/nocommit"
circom "$HERE/halp-auth-bls12381-nocommit.circom" --r1cs --wasm --prime bls12381 -o "$B/nocommit" -l "$HERE/circomlib-bls12381"

# field-width unit tests
mkdir -p "$B/fw/orig" "$B/fw/patched" "$B/fw/b2n"
circom "$HERE/field-width-tests/n2b-strict.circom" --r1cs --wasm --prime bls12381 -o "$B/fw/orig" -l "$REPO/circuits/node_modules"
circom "$HERE/field-width-tests/n2b-strict.circom" --r1cs --wasm --prime bls12381 -o "$B/fw/patched" -l "$HERE/circomlib-bls12381"
circom "$HERE/field-width-tests/b2n-strict-patched.circom" --r1cs --wasm --prime bls12381 -o "$B/fw/b2n" -l "$HERE/circomlib-bls12381"

# line-level record of every change against circomlib 2.0.5 and the shipped circuit
( cd "$REPO" && diff -u "circuits/halp-auth.circom" "scratch/bls12381-legb-port-2026-12-13/halp-auth-bls12381.circom" ) > "$HERE/halp-auth-bls12381.diff" || true
( cd "$REPO" && for f in babyjub.circom montgomery.circom bitify.circom aliascheck.circom compconstant.circom poseidon.circom; do
    diff -u "circuits/node_modules/circomlib/circuits/$f" "scratch/bls12381-legb-port-2026-12-13/circomlib-bls12381/circomlib/circuits/$f" || true
  done ) > "$HERE/circomlib-bls12381.diff"
echo "build done: $B"
