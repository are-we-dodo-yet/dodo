#!/usr/bin/env -S deno run --check --allow-write=. --allow-read=. --lock=./tools/deno.lock.json
// Copyright 2018-2026 the Deno authors. MIT license.
/**
 * Build steps for Dodo release and debug builds.
 */
import { Steps } from "./steps.ts";
import {
  DEFAULT_BINARIES,
  DEFAULT_PACKAGES,
  GITHUB_TOKEN,
  LLVM_VERSION,
  PANIC_TRACE,
  PANIC_TRACE_FRAME_POINTER,
  SUPPORTED_ARCHITECTURE,
  SUPPORTED_PLATFORM,
  SYSROOT_TIMEOUT,
} from "./constants.ts";

type BuildOptions = {
  release: boolean;
  platform: SUPPORTED_PLATFORM;
  arch: SUPPORTED_ARCHITECTURE;
  targets: { packages?: string[]; binaries?: string[] };
  useSysroot: boolean;
  traceStartupOrder: boolean;
};

export function build({
  release = false,
  platform: PLATFORM = SUPPORTED_PLATFORM.LINUX,
  arch: ARCH = SUPPORTED_ARCHITECTURE.ARM64,
  targets: {
    packages = DEFAULT_PACKAGES,
    binaries: bins = DEFAULT_BINARIES,
  } = {},
  useSysroot,
  traceStartupOrder,
}: Partial<BuildOptions> = {}) {
  const steps = new Steps();

  steps.add(
    "Pre-install Rustup",
    "./scripts/install_rust.sh",
  );

  steps.add(
    "Install Rust Toolchain",
    "dsherret/rust-toolchain-file@v1",
  );

  steps.add(
    "Install Deno",
    "denoland/setup-deno@v2",
    { with: { "deno-version": "v2.x" } },
  );

  steps.add(
    "Install Node",
    "actions/setup-node@v6",
    { with: { "node-version": 22 } },
  );

  steps.add(
    "Install Python",
    "actions/setup-python@v6",
    { with: { "python-version": "3.11" } },
  );

  if (PLATFORM === SUPPORTED_PLATFORM.WINDOWS) {
    steps.add("Remove Unused Pythons", "python_cleanup.ps1", { shell: "pwsh" });
  }

  if (PLATFORM === SUPPORTED_PLATFORM.LINUX) {
    if (useSysroot) {
      steps.add(
        "Setup incremental Link-time Optimization and Sysroot Build",
        "use_sysroot.sh",
        {
          timeoutMinutes: SYSROOT_TIMEOUT,
          env: { LLVM_VERSION },
        },
      );
    }

    if (release) {
      steps.add(
        "Configure frame-pointer panic traces",
        "./scripts/frame_pointer_config.sh",
      );
    }
  }

  let macPrebuildStep: string | undefined;
  if (PLATFORM === SUPPORTED_PLATFORM.MACOS) {
    macPrebuildStep = steps.add(
      "MacOS Prebuild",
      'echo "${GITHUB_WORKSPACE}/third_party/prebuilt/mac" >> $GITHUB_PATH',
      { env: { GITHUB_TOKEN } },
    );
  }

  if (
    PLATFORM === SUPPORTED_PLATFORM.MACOS &&
    ARCH === SUPPORTED_ARCHITECTURE.ARM64
  ) {
    steps.add(
      "Install MacOS ARM64 LLD",
      "/tools/install_prebuilt.js ld64.lld",
      { needs: macPrebuildStep ? [macPrebuildStep] : undefined },
    );
  }

  const BUILD_COMMAND = "cargo build --locked" + (release ? " --release" : "") +
    packages.map((p) => `-p ${p}`).join(" ") +
    bins.map((bin) => `--bin ${bin}`).join(" ") +
    (PLATFORM === SUPPORTED_PLATFORM.LINUX && release
      ? ` --features=${PANIC_TRACE_FRAME_POINTER} -Zbuild-std=core,alloc,std,proc_macro,panic_abort`
      : ` --features=${PANIC_TRACE}`);

  if (!traceStartupOrder) {
    steps.add("Build", BUILD_COMMAND, {
      env: release
        ? { DENO_SNAPSHOT_MINIFY_SOURCES: "1" }
        : { CARGO_PROFILE_DEV_DEBUG: "0" },
    });
  }

  if (release && traceStartupOrder) {
    const env = {
      NO_COLOR: "1",
      STARTUP_ORDER_FILEPATH: `target/release/startup-order-${
        ARCH === SUPPORTED_ARCHITECTURE.ARM64
          ? "aarch64-apple-darwin"
          : "x86_64-unknown-linux-gnu"
      }.order`,
    };

    steps.add(
      "Trace Startup Order",
      "./scripts/trace_startup_order.sh",
      {
        env: { ...env, PLATFORM: String(PLATFORM) },
      },
    );

    steps.add(
      "Build Deno With Traced Startup Order",
      BUILD_COMMAND,
      {
        env: {
          DENO_SNAPSHOT_MINIFY_SOURCES: "1",
          DENO_USE_STARTUP_ORDER: "1",
          DENO_STARTUP_ORDER_FILE:
            `\\${"{{ github.workspace }}"}${env.STARTUP_ORDER_FILEPATH}`,
        },
      },
    );

    steps.add(
      "Verify Startup Order",
      "./scripts/verify_startup_order.sh",
      { env },
    );
  }

  if (release) {
    steps.add(
      "Build QuickJS Backend",
      PLATFORM === SUPPORTED_PLATFORM.WINDOWS
        ? "./scripts/quickjs_build.ps1"
        : "./scripts/quickjs_build.sh",
      {
        env: SUPPORTED_PLATFORM.LINUX ? { LIB: ".so" } : { LIB: ".dylib" },
      },
    );

    if (
      PLATFORM === SUPPORTED_PLATFORM.LINUX &&
      ARCH === SUPPORTED_ARCHITECTURE.X86
    ) {
      steps.add(
        "Tarball",
        "./scripts/tarball.sh",
      );
    }

    steps.add(
      "Generate Type Declarations",
      `target/release/deno${
        SUPPORTED_PLATFORM.WINDOWS ? ".exe" : ""
      } types > lib.deno.d.ts`,
    );
  }

  return steps;
}
