#!/usr/bin/env bash
# Fetches the public parts of NACRE at pinned commits, builds the floor benchmark and tests it. vendor/ and target/ are ignored.
#   zo0k            the opening of NACRE's proof; the paper names this commit (reference 141)
#   sqisign-rs      field arithmetic and signatures (reference 122; the paper names no commit)
#   sqisign-rs-pb   an author's fork: nacre-update/ has 3 of the prototype's 15 Rust files, not its prover. Only read, not built.
set -euo pipefail
cd "$(dirname "$(realpath "$0")")"
get() { [ -d "vendor/$1" ] || git clone -q "https://github.com/$2" "vendor/$1"; git -C "vendor/$1" checkout -q "$3"
  [ -z "$(git -C "vendor/$1" status --porcelain)" ] || { echo "vendor/$1 was modified"; exit 1; }; }
get zo0k WizardOfMenlo/zo0k 126267e
get sqisign-rs anchorageoss/sqisign-rs 0e94157
get sqisign-rs-pb pbarreto-crypto/sqisign-rs eedf00d
export CARGO_TARGET_DIR=$PWD/target RUSTFLAGS="-C target-cpu=native"
cd native && cargo test && cargo build --release
