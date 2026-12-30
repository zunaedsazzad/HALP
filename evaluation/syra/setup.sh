#!/usr/bin/env bash
# Fetches the authors' SyRA code (docknetwork/crypto, crate syra 0.3.0; the paper thanks its author for the implementation) at a
# pinned commit, runs their tests and builds our benchmark. vendor/ and target/ are not ours. About 5 minutes the first time.
set -euo pipefail
cd "$(dirname "$(realpath "$0")")"
COMMIT=224f195bb8babc2d0de5256135120e0aca9fbd19   # main of 2 October 2025, the latest; last change to syra/ on 10 August 2025
[ -d vendor/dock-crypto ] || git clone -q https://github.com/docknetwork/crypto vendor/dock-crypto
git -C vendor/dock-crypto fetch -q --depth 1 origin "$COMMIT" 2>/dev/null || true
git -C vendor/dock-crypto checkout -q "$COMMIT"
[ -z "$(git -C vendor/dock-crypto status --porcelain)" ] || { echo "vendor/dock-crypto was modified"; exit 1; }
export CARGO_TARGET_DIR=$PWD/target RUSTFLAGS="-C target-cpu=native"
(cd vendor/dock-crypto && cargo test --release -p syra)   # the authors' 5 tests, about 2 minutes
(cd native && cargo build --release)
