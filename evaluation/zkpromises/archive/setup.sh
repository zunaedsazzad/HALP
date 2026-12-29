#!/usr/bin/env bash
# The authors' archived version of zk-promises (zenodo.org/records/14728077, January 2025): the version of the paper's
# Table 2. Not part of run-all.sh. Then: cd archive && cargo test --release --locked -- --nocapture --test-threads 1
set -euo pipefail
cd "$(dirname "$(realpath "$0")")/../vendor"
[ -f zenodo.tar ] || curl -sSfL -o zenodo.tar "https://zenodo.org/records/14728077/files/zk-callbacks.tar.gz?download=1"
echo "5decc856b7d7b6bef48d22710289b8d7  zenodo.tar" | md5sum -c -
rm -rf zenodo; mkdir zenodo
tar xf zenodo.tar --no-same-owner --strip-components=1 -C zenodo --exclude=.git --exclude=.idea   # a plain tar, despite its name
