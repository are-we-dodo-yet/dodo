#!/bin/bash
set -euo pipefail
echo "RUSTC_BOOTSTRAP=1" >> "$GITHUB_ENV"
{
  echo "RUSTFLAGS<<DENO_RUSTFLAGS"
  echo "${RUSTFLAGS} -C force-frame-pointers=yes -C force-unwind-tables=no -C link-arg=-Wl,--no-eh-frame-hdr"
  echo "DENO_RUSTFLAGS"
} >> "$GITHUB_ENV"
