#!/usr/bin/env bash
# Fetches zk-promises (github.com/moshih/zk-promises, USENIX Security 2025) at a pinned commit and makes the patched
# copy that native/ measures next to the original. vendor/ is git-ignored; patches/ is ours.
#   vendor/zk-promises   the authors' code, untouched                                              ("published")
#   vendor/zkp_tuned     + patches/01-tuned.patch: speed only, the constraints stay the same       ("tuned")
set -euo pipefail
cd "$(dirname "$(realpath "$0")")"
COMMIT=1fa962802712add02019338041946a1f4b671931
[ -d vendor/zk-promises ] || git clone -q https://github.com/moshih/zk-promises vendor/zk-promises
git -C vendor/zk-promises checkout -q "$COMMIT"
[ -z "$(git -C vendor/zk-promises status --porcelain)" ] || { echo "vendor/zk-promises was modified"; exit 1; }
rm -rf vendor/zkp_tuned; mkdir -p vendor/zkp_tuned
cp -r vendor/zk-promises/{Cargo.toml,src,benches} vendor/zkp_tuned/
sed -i '0,/^version = .*/s//version = "0.1.1"/' vendor/zkp_tuned/Cargo.toml   # cargo cannot lock two equal versions
patch -s -p1 -d vendor/zkp_tuned < patches/01-tuned.patch
echo "zk-promises at $COMMIT: vendor/zk-promises, vendor/zkp_tuned"
