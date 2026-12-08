#!/bin/bash
set -euo pipefail
mkdir -p target/release
tar --exclude=".git*" --exclude=target --exclude=third_party/prebuilt \
  -czvf target/release/deno_src.tar.gz -C .. deno
