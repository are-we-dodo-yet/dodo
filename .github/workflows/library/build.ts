#!/usr/bin/env -S deno run --check --allow-write=. --allow-read=. --lock=./tools/deno.lock.json
// Copyright 2018-2026 the Deno authors. MIT license.
/**
 * Build steps for Dodo release and debug builds.
 */
import { step, type StepLike } from "jsr:@david/gagen@0.3.1";
import { template } from "./templates.ts";
import {
  DEFAULT_BINARIES,
  DEFAULT_PACKAGES,
  GITHUB_TOKEN,
  INSTALL_DENO,
  INSTALL_NODE,
  INSTALL_PYTHON,
  INSTALL_RUST,
  PANIC_TRACE,
  PANIC_TRACE_FRAME_POINTER,
  PLATFORM,
  USE_SYSROOT,
  V8,
  WINDOWS_PYTHON_CLEANUP,
} from "./constants.ts";

type BuildOptions = {
  release?: boolean;
  os?: "LINUX" | "MAC" | "WINDOWS";
  arch?: "x86_64" | "aarch64";
  targets?: { packages?: string[]; bins?: string[] };
  useSysroot?: boolean;
  framePointers?: boolean;
  runStartupOrder?: boolean;
};

export function build({
  release = false,
  os = "LINUX",
  arch = "aarch64",
  targets: {
    packages = DEFAULT_PACKAGES,
    bins = DEFAULT_BINARIES,
  } = {},
  useSysroot,
  framePointers: hasFramePointers,
  runStartupOrder: traceStartupOrder,
}: BuildOptions = {}): readonly StepLike[] {
  const isLinux = os === "LINUX",
    // isMacos = os === "MAC",
    isWindows = os === "WINDOWS",
    isAarch64 = arch === "aarch64",
    { LIB, BIN } = PLATFORM[os];

  const steps = [INSTALL_RUST, INSTALL_DENO, INSTALL_NODE, INSTALL_PYTHON];

  if (isWindows) steps.push(WINDOWS_PYTHON_CLEANUP);
  if (isLinux && useSysroot) steps.push(USE_SYSROOT);

  // TODO:
  // if (isMacos) steps.push(macosPrebuiltStep(isAarch64));

  const BUILD_COMMAND = "cargo build --locked" + (release ? " --release" : "") +
    packages.map((p) => `-p ${p}`).join(" ") +
    bins.map((bin) => `--bin ${bin}`).join(" ") +
    (hasFramePointers
      ? ` --features=${PANIC_TRACE_FRAME_POINTER} -Zbuild-std=core,alloc,std,proc_macro,panic_abort`
      : ` --features=${PANIC_TRACE}`);

  if (hasFramePointers) {
    steps.push({
      name: "Configure frame-pointer panic traces",
      run: template("frame_pointer.sh"),
    });
  }

  if (!traceStartupOrder) {
    steps.push({
      name: `Build ${release ? "release" : "debug"}`,
      env: release
        ? { DENO_SNAPSHOT_MINIFY_SOURCES: "1" }
        : { CARGO_PROFILE_DEV_DEBUG: "0" },
      run: BUILD_COMMAND,
    });
  }

  if (release && traceStartupOrder) {
    const STARTUP_ORDER_FILEPATH = `target/release/startup-order-${
      isAarch64 ? "aarch64-apple-darwin" : "x86_64-unknown-linux-gnu"
    }.order`;

    steps.push(
      {
        name: "Trace startup order",
        run: template(`trace_startup_order.${os}.sh`, {
          STARTUP_ORDER_FILEPATH,
        }),
        env: { NO_COLOR: "1" },
      },
      {
        name: "Relink release deno with startup order",
        run: BUILD_COMMAND,
        env: {
          DENO_SNAPSHOT_MINIFY_SOURCES: "1",
          DENO_USE_STARTUP_ORDER: "1",
          DENO_STARTUP_ORDER_FILE:
            `\\${"{{ github.workspace }}"}${STARTUP_ORDER_FILEPATH}`,
        },
      },
      {
        name: "Verify startup order",
        run: template("verify_startup_order.sh", {
          STARTUP_ORDER_FILEPATH,
        }),
        env: { NO_COLOR: "1" },
      },
    );
  }

  if (release) {
    steps.push({
      name: "Build QuickJS backend",
      run: template(isWindows ? "build_quickjs.ps1" : "build_quickjs.sh", {
        V8,
        LIB,
        BIN,
      }),
    });

    if (isLinux && !isAarch64) {
      steps.push({
        name: "Create source tarball",
        run: template("tarball.sh"),
      });
    }

    steps.push({
      name: "Generate type declarations",
      run: `target/release/deno${BIN} types > lib.deno.d.ts`,
    });
  }

  return steps.map(step);
}

function macosPrebuiltStep(isAarch64: boolean): StepLike {
  const prebuiltStep = step({
    name: "Setup macOS prebuilt",
    env: { GITHUB_TOKEN },
    run: 'echo "${GITHUB_WORKSPACE}/third_party/prebuilt/mac" >> $GITHUB_PATH',
  });

  if (isAarch64) {
    return step.dependsOn(prebuiltStep)({
      name: "Install macOS aarch64 lld",
      env: { GITHUB_TOKEN },
      run: "./tools/install_prebuilt.js ld64.lld",
    });
  }
  return prebuiltStep;
}
