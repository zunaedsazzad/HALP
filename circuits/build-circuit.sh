#!/bin/bash
# HALP Circuit Build Script for Linux
# This script compiles the circuit, runs trusted setup, and exports keys
#
# The circuit runs on BLS12-381 (circom --prime bls12381; docs/leg-b-curve-migration.md). It
# includes the BLS12-381 circomlib fork in vendor/circomlib-bls12381 by relative path, so the
# compile passes no -l library path and the stock BN254 circomlib in node_modules is never used.
# The setup step makes DEV-ONLY single-party keys; deployment keys come from the R-3 ceremony.
#
# Prerequisites:
#   1. Circom compiler installed (via Cargo):
#      git clone https://github.com/iden3/circom.git && cd circom
#      cargo build --release && cargo install --path circom
#   2. Node.js 18+ and npm installed
#
# Usage:
#   ./build-circuit.sh              # Full build (local DEV-ONLY ptau, power 15)
#   ./build-circuit.sh --skip-ptau  # Skip ptau generation (reuse build/pot_bls12381_dev-only.ptau)
#   ./build-circuit.sh --clean      # Clean and rebuild

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/build"

# Source cargo env if available
[ -f "$HOME/.cargo/env" ] && source "$HOME/.cargo/env"

# Parse arguments
CLEAN=false
SKIP_SETUP=false
SKIP_PTAU=false
USE_HERMEZ=false
PTAU_POWER=15

for arg in "$@"; do
    case $arg in
        --clean)     CLEAN=true ;;
        --skip-setup) SKIP_SETUP=true ;;
        --skip-ptau) SKIP_PTAU=true ;;
        --hermez)    USE_HERMEZ=true ;;
        --power=*)   PTAU_POWER="${arg#*=}" ;;
        --help)
            echo "HALP Circuit Build Script (Linux)"
            echo "================================="
            echo ""
            echo "Usage: ./build-circuit.sh [options]"
            echo ""
            echo "Options:"
            echo "  --clean        Clean build directory before building"
            echo "  --skip-setup   Skip trusted setup (use existing ptau/zkey)"
            echo "  --skip-ptau    Skip Powers of Tau generation (use existing)"
            echo "  --hermez       Refused: the Hermez ptau is BN254-only (the circuit is BLS12-381)"
            echo "  --power=N      Powers of Tau size 2^N (default: 15)"
            echo "  --help         Show this help message"
            exit 0
            ;;
    esac
done

echo ""
echo "======================================================================"
echo "  HALP Authentication Circuit Builder"
echo "======================================================================"

echo ""
echo "Configuration:"
echo "  Clean build:     $CLEAN"
echo "  Skip setup:      $SKIP_SETUP"
echo "  Skip PTAU:       $SKIP_PTAU"
echo "  PTAU Power:      2^$PTAU_POWER"

if [ "$USE_HERMEZ" = true ]; then
    echo ""
    echo "  ✗ --hermez is not available: the Hermez Powers of Tau is BN254-only and the circuit"
    echo "    runs on BLS12-381. Production phase 1 comes from the R-3 ceremony (docs/leg-b-curve-migration.md §6)."
    exit 1
fi

# Clean
if [ "$CLEAN" = true ]; then
    echo ""
    echo "[Cleaning Build Directory]"
    rm -rf "$BUILD_DIR"
    rm -rf "$SCRIPT_DIR/../wallet-sdk/circuits"
    rm -rf "$SCRIPT_DIR/../verifier-service/circuits"
    echo "  ✓ Cleaned"
fi

# Check prerequisites
echo ""
echo "[Checking Prerequisites]"

if ! command -v node &> /dev/null; then
    echo "  ✗ Node.js not found. Install from https://nodejs.org"
    exit 1
fi
echo "  Node.js: $(node --version)"

if ! command -v npm &> /dev/null; then
    echo "  ✗ npm not found"
    exit 1
fi
echo "  npm: $(npm --version)"

if ! command -v circom &> /dev/null; then
    echo "  ✗ Circom not found"
    echo "  Install via: git clone https://github.com/iden3/circom.git"
    echo "               cd circom && cargo build --release && cargo install --path circom"
    exit 1
fi
echo "  Circom: $(circom --version)"

# Install dependencies
echo ""
echo "[Installing Dependencies]"
cd "$SCRIPT_DIR"
if [ ! -d "node_modules" ]; then
    npm install
else
    echo "  Dependencies already installed"
fi

# Compile circuit
echo ""
echo "[Compiling Circuit]"
mkdir -p "$BUILD_DIR"

echo "  Source: halp-auth.circom"
echo "  Compiling with circom (--prime bls12381)..."

circom halp-auth.circom --r1cs --wasm --sym --prime bls12381 -o build

if [ -f "$BUILD_DIR/halp-auth.r1cs" ] && [ -d "$BUILD_DIR/halp-auth_js" ]; then
    R1CS_SIZE=$(du -k "$BUILD_DIR/halp-auth.r1cs" | cut -f1)
    echo "  ✓ R1CS generated: ${R1CS_SIZE} KB"
    echo "  ✓ WASM generated: build/halp-auth_js/"
else
    echo "  ✗ Compilation outputs not found!"
    exit 1
fi

# Trusted setup
if [ "$SKIP_SETUP" = false ]; then
    echo ""
    echo "[Running Trusted Setup]"

    SETUP_ARGS=""
    if [ "$SKIP_PTAU" = true ]; then
        SETUP_ARGS="--skip-ptau"
    else
        SETUP_ARGS="--power=$PTAU_POWER"
    fi

    echo "  This may take several minutes..."
    node scripts/trusted-setup.js $SETUP_ARGS
fi

# Export keys
echo ""
echo "[Exporting Keys]"
node scripts/export-keys.js

echo ""
echo "======================================================================"
echo "  BUILD COMPLETE!"
echo "======================================================================"
echo ""
echo "Generated files in circuits/build/:"
echo "  - halp-auth.r1cs           (constraint system)"
echo "  - halp-auth_js/halp-auth.wasm (witness calculator)"
echo "  - halp-auth_final.zkey     (proving key, DEV-ONLY single-party setup)"
echo "  - verification_key.json    (verification key)"
echo "  - setup-provenance.json    (what made the keys)"
echo ""
echo "Exported to services:"
echo "  - wallet-sdk/circuits/     (wasm, zkey, vkey)"
echo "  - verifier-service/circuits/ (vkey)"
