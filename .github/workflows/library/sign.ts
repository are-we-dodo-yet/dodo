#!/usr/bin/env -S deno run --check --allow-write=. --allow-read=. --lock=./tools/deno.lock.json
// Copyright 2018-2026 the Deno authors. MIT license.
/**
 * Sign and pack steps for Dodo release binaries.
 */
import { step, type StepLike } from "jsr:@david/gagen@0.3.1";
import { template } from "./templates.ts";
import {
  INSTALL_DENO,
  BUILD_MATRIX,
  GITHUB_TOKEN,
  APPLE_CODESIGN_KEY,
  APPLE_CODESIGN_PASSWORD,
  AZURE_CLIENT_ID,
  AZURE_TENANT_ID,
  AZURE_SUBSCRIPTION_ID,
  V8,
  QUICK_JS,
  PLATFORM,
} from "./constants.ts";

export function sign(
  { platform = "linux" }: { platform?: "linux" | "macos" | "windows" } = {},
): readonly StepLike[] {
  switch (platform) {
    case "windows":
      return _windows();
    case "macos":
      return _mac();
    case "linux":
    default:
      return _linux();
  }
}

function _linux(): readonly StepLike[] {
  return [
    step({
      name: "Pre-release (linux)",
      run: template("sign.linux.sh", {
        BUILD_MATRIX,
        LIB: PLATFORM.LINUX.LIB,
        V8,
        QUICK_JS,
      }),
    }),
  ];
}

function _mac(): readonly StepLike[] {
  return [
    step.dependsOn(INSTALL_DENO)({
      name: "Install rust-codesign",
      env: { GITHUB_TOKEN },
      run: "./tools/install_prebuilt.js rcodesign",
    }),
    step({
      name: "Pre-release (mac)",
      env: {
        APPLE_CODESIGN_KEY,
        APPLE_CODESIGN_PASSWORD,
      },
      run: template("sign.macos.sh", {
        BUILD_MATRIX,
        BIN: PLATFORM.MAC.BIN,
        LIB: PLATFORM.MAC.LIB,
        V8,
        QUICK_JS,
      }),
    }),
  ];
}

function _windows(): readonly StepLike[] {
  return [
    step({
      name: "Authenticate with Azure (windows)",
      uses: "azure/login@v2",
      with: {
        "client-id": AZURE_CLIENT_ID,
        "tenant-id": AZURE_TENANT_ID,
        "subscription-id": AZURE_SUBSCRIPTION_ID,
        "enable-AzPSSession": true,
      },
    }),
    step({
      name: `Code sign deno${PLATFORM.WINDOWS.BIN} (windows)`,
      uses: "Azure/artifact-signing-action@v0",
      with: {
        "endpoint": "https://eus.codesigning.azure.net/",
        "trusted-signing-account-name": "deno-cli-code-signing",
        "certificate-profile-name": "deno-cli-code-signing-cert",
        "files-folder": "target/release",
        "files-folder-filter": `deno${PLATFORM.WINDOWS.BIN}`,
        "file-digest": "SHA256",
        "timestamp-rfc3161": "http://timestamp.acs.microsoft.com",
        "timestamp-digest": "SHA256",
        "exclude-environment-credential": true,
        "exclude-workload-identity-credential": true,
        "exclude-managed-identity-credential": true,
        "exclude-shared-token-cache-credential": true,
        "exclude-visual-studio-credential": true,
        "exclude-visual-studio-code-credential": true,
        "exclude-azure-cli-credential": false,
      },
    }),
    step({
      name: "Verify signature (windows)",
      shell: "pwsh",
      run: template("verify.ps1", PLATFORM.WINDOWS),
    }),
    step({
      name: "Pre-release (windows)",
      shell: "pwsh",
      run: template("sign.ps1", {
        ...PLATFORM.WINDOWS,
        BUILD_MATRIX,
        V8,
        QUICK_JS,
      }),
    }),
  ];
}
