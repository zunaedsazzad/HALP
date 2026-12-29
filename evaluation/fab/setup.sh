#!/usr/bin/env bash
# Fetches FAB (github.com/SDABIS/mls_fab, MPL-2.0) at a pinned commit and makes the two patched copies of its
# fab_core crate that native/ measures next to the original. vendor/ is git-ignored; patches/ is ours.
#   vendor/mls_fab        the authors' code, untouched                      ("published")
#   vendor/fab_tuned      + patches/01-tuned.patch                          ("tuned")
#   vendor/fab_corrected  + patches/01-tuned.patch + 02-corrected.patch     ("corrected")
set -euo pipefail
cd "$(dirname "$(realpath "$0")")"
COMMIT=52d4066c18cbaba249ed78a1bf36821d71179b49
[ -d vendor/mls_fab ] || git clone -q https://github.com/SDABIS/mls_fab vendor/mls_fab
git -C vendor/mls_fab checkout -q "$COMMIT"
[ -z "$(git -C vendor/mls_fab status --porcelain)" ] || { echo "vendor/mls_fab was modified"; exit 1; }
copy() { # name version patches...
  local dir=vendor/$1 v=$2; shift 2
  rm -rf "$dir"; mkdir -p "$dir"; cp -r vendor/mls_fab/fab_core "$dir/fab_core"
  # same workspace settings, only this crate; another version, because cargo cannot lock two equal ones
  sed -e '/^members/,/]$/c members = ["fab_core"]' -e '0,/^version = .*/s//version = "'"$v"'"/' vendor/mls_fab/Cargo.toml > "$dir/Cargo.toml"
  for p in "$@"; do patch -s -p1 -d "$dir" < "patches/$p"; done
}
copy fab_tuned 0.1.1 01-tuned.patch
copy fab_corrected 0.1.2 01-tuned.patch 02-corrected.patch
echo "FAB at $COMMIT: vendor/mls_fab, vendor/fab_tuned, vendor/fab_corrected"
