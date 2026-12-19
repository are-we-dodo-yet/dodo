#!/usr/bin/env -S deno run --check --allow-write=. --allow-read=. --lock=./tools/deno.lock.json
// Copyright 2018-2026 the Deno authors. MIT license.

// TODO: organize, extract version numbers

export const ARCH = "{{ matrix.arch }}";
export const GITHUB_TOKEN = "{{ secrets.GITHUB_TOKEN }}";

export const LLVM_VERSION = "23";

export const DEFAULT_PACKAGES = [
  "deno",
  "denort",
  "test_server",
  "denort_desktop",
];
export const DEFAULT_BINARIES = ["deno", "denort", "test_server"];

export const PANIC_TRACE = "deno/panic-trace";
export const PANIC_TRACE_FRAME_POINTER = "deno/panic-trace-frame-pointer";

export const SYSROOT_TIMEOUT = 10;

export const WINDOWS_SIGNING_OPTIONS = {
  "endpoint": "https://eus.codesigning.azure.net/",
  "trusted-signing-account-name": "deno-cli-code-signing",
  "certificate-profile-name": "deno-cli-code-signing-cert",
  "files-folder": "target/release",
  "files-folder-filter": "deno.exe",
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
};

export const AZURE_LOGIN = {
  "client-id": "{{ secrets.AZURE_CLIENT_ID }}",
  "tenant-id": "{{ secrets.AZURE_TENANT_ID }}",
  "subscription-id": "{{ secrets.AZURE_SUBSCRIPTION_ID }}",
  "enable-AzPSSession": true,
};

export const APPLE_SIGNING_OPTIONS = {
  APPLE_CODESIGN_KEY: "{{ secrets.APPLE_CODESIGN_KEY }}",
  APPLE_CODESIGN_PASSWORD: "{{ secrets.APPLE_CODESIGN_PASSWORD }}",
};


export enum SUPPORTED_PLATFORM {
  LINUX = "linux",
  MACOS = "macos",
  WINDOWS = "windows"
};

export enum SUPPORTED_ARCHITECTURE {
  ARM64 = "aarch64",
  X86 = "x86_64"
}