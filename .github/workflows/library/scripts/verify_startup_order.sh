#!/bin/bash
set -euo pipefail
target/release/deno run -A tools/startup_order/verify_orderfile.ts \
  --baseline-binary target/release/deno-before-startup-order \
  --binary target/release/deno \
  --order "${STARTUP_ORDER_PATH}" \
  --output "${STARTUP_ORDER_PATH}.verify.json"
