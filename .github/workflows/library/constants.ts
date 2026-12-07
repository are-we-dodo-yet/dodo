#!/usr/bin/env -S deno run --check --allow-write=. --allow-read=. --lock=./tools/deno.lock.json
// Copyright 2018-2026 the Deno authors. MIT license.

import { template } from "./templates";

export const INSTALL_DENO = {
  name: "Install Deno",
  uses: "denoland/setup-deno@v2",
  with: { "deno-version": "v2.x" },
};

export const INSTALL_NODE = {
  name: "Install Node",
  uses: "actions/setup-node@v6",
  with: { "node-version": 22 },
};

export const BUILD_MATRIX = "{{ matrix.arch }}";
export const GITHUB_TOKEN = "{{ secrets.GITHUB_TOKEN }}";
export const APPLE_CODESIGN_KEY = "{{ secrets.APPLE_CODESIGN_KEY }}";
export const APPLE_CODESIGN_PASSWORD = "{{ secrets.APPLE_CODESIGN_PASSWORD }}";
export const AZURE_CLIENT_ID = "{{ secrets.AZURE_CLIENT_ID }}";
export const AZURE_TENANT_ID = "{{ secrets.AZURE_TENANT_ID }}";
export const AZURE_SUBSCRIPTION_ID = "{{ secrets.AZURE_SUBSCRIPTION_ID }}";

export const LLVM_VERSION = "23";
export const INSTALL_PACKAGES =
  `sudo apt-get install -y --no-install-recommends clang-${LLVM_VERSION} clang-tools-${LLVM_VERSION} clang-format-${LLVM_VERSION} clang-tidy-${LLVM_VERSION}`;

export const DEFAULT_PACKAGES = [
  "deno",
  "denort",
  "test_server",
  "denort_desktop",
];
export const DEFAULT_BINARIES = ["deno", "denort", "test_server"];

export const PANIC_TRACE = "deno/panic-trace";
export const PANIC_TRACE_FRAME_POINTER = "deno/panic-trace-frame-pointer";

export const V8 = ".v8";
export const QUICK_JS = "quickjs";

export const PLATFORM = {
  LINUX: { LIB: ".so", BIN: "" },
  MAC: { LIB: ".dylib", BIN: "" },
  WINDOWS: { LIB: ".dll", BIN: ".exe" },
} as const;

// -- TODO: ORGANIZE

export const BACKTICK = "`";
export const SYSROOT_TIMEOUT = 10;

export const USE_SYSROOT = {
  name: "Set up incremental LTO and sysroot build",
  timeoutMinutes: SYSROOT_TIMEOUT,
  run: template("sysroot.sh", {
    LLVM_VERSION,
    INSTALL_PACKAGES,
    BACKTICK,
  }),
};

export const INSTALL_RUST = [
  {
    name: "Pre-install rustup 1.28.2 (workaround broken 1.29.0)",
    shell: "bash",
    run: template("install_rust.sh"),
  },
  {
    uses: "dsherret/rust-toolchain-file@v1",
  },
];

export const INSTALL_PYTHON = {
  name: "Install Python",
  uses: "actions/setup-python@v6",
  with: { "python-version": "3.11" },
};

export const WINDOWS_PYTHON_CLEANUP = {
  name: "Remove unused Python versions",
  shell: "pwsh",
  run: template("python_cleanup.ps1"),
};
