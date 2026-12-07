#!/bin/bash
set -euo pipefail
target/release/deno run -A tools/startup_order/generate_linux_function_orderfile.ts \
  --binary $GITHUB_WORKSPACE/target/release/deno-before-startup-order \
  --output $GITHUB_WORKSPACE/${STARTUP_ORDER_PATH} \
  --repeats 3 --workload-profile run-first
