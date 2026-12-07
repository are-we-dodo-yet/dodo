#!/usr/bin/env -S deno run --check --allow-write=. --allow-read=. --lock=./tools/deno.lock.json
// Copyright 2018-2026 the Deno authors. MIT license.

// export const INSTALL_DENO = {
//   name: "Install Deno",
//   uses: "denoland/setup-deno@v2",
//   with: { "deno-version": "v2.x" },
// };




import {
  APPLE_SIGNING_OPTIONS,
  AZURE_LOGIN,
  GITHUB_TOKEN,
  SUPPORTED_ARCHITECTURE,
  SUPPORTED_PLATFORM,
  WINDOWS_SIGNING_OPTIONS,
} from "./constants.ts";

export function sign(
  {
    platform = SUPPORTED_PLATFORM.LINUX,
    arch: ARCH = SUPPORTED_ARCHITECTURE.ARM64,
  }: { platform?: SUPPORTED_PLATFORM; arch?: SUPPORTED_ARCHITECTURE } = {},
) {
  const windows = platform === SUPPORTED_PLATFORM.WINDOWS, steps = new Steps();

  switch (platform) {
    case SUPPORTED_PLATFORM.WINDOWS:
      steps.add(
        "Authenticate with Azure",
        "azure/login@v2",
        { with: AZURE_LOGIN },
      );
      steps.add(
        "Codesign deno.exe",
        "azure/artifact-signing-action@v0",
        { with: WINDOWS_SIGNING_OPTIONS },
      );
      steps.add(
        "Verify Signature",
        "./scripts/verify_signature.ps1",
        { shell: "pwsh" },
      );
      break;
    case SUPPORTED_PLATFORM.MACOS: {
      const installDenoStep = steps.add(
        "Install Deno",
        "denoland/setup-deno@v2",
        { with: { "deno-version": "v2.x" } }
      );

      steps.add(
        "Install Rust-Codesign",
        "/tools/install_prebuilt.js rcodesign",
        { env: { GITHUB_TOKEN }, dependencies: [installDenoStep] },
      );
      break;
    }
  }

  steps.add(
    "Pre-release",
    windows ? "sign.ps1" : `sign.${platform}.sh`,
    {
      shell: windows ? "pwsh" : "bash",
      env: platform === SUPPORTED_PLATFORM.MACOS
        ? { ARCH, ...APPLE_SIGNING_OPTIONS }
        : { ARCH },
    },
  );

  return steps;
}
