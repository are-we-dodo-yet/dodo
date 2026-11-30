// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// The one rtci-ffi release this shim is written for, and the SHA-256 of
// every file of it the shim opens or imports. The digests are pinned here,
// in code, so a library or bindings file that differs by one byte from the
// published release is refused before it is opened (library.ts) or written
// (fetch.ts). Moving to another release is a change to this file: its
// version, and the digests from the release's `<file>.sha256` assets (or its
// `SHA256SUMS`).

/** The rtci-ffi release (https://github.com/Brainwires/rtci-ffi). */
export const RTCI_FFI_VERSION = "0.2.0";

/** What the library's `buildId()` must return. */
export const EXPECTED_BUILD_ID = `rtci-ffi/${RTCI_FFI_VERSION}`;

/** Where the release's assets are downloaded from (fetch.ts). */
export const RELEASE_BASE_URL =
  `https://github.com/Brainwires/rtci-ffi/releases/download/v${RTCI_FFI_VERSION}/`;

/** The generated bindings (dodo-bindgen); `rtci_ffi.ts` imports
 * `rust_type.ts` and opens the library beside itself. */
export const BINDINGS_FILE = "rtci_ffi.ts";
export const RUST_TYPE_FILE = "rust_type.ts";

/** SHA-256 (hex) of every file of rtci-ffi v0.2.0 the shim uses, from the
 * release's `.sha256` assets and `SHA256SUMS`. */
export const PINNED_SHA256: Readonly<Record<string, string>> = Object.freeze({
  "rtci_ffi.ts":
    "4a35a1e96eb5d5d65cbdc227e89fbb82ebf9f1b1e93bcecfe97a3f127017632e",
  "rust_type.ts":
    "3390361cef33d6484bba1d08bb23429bd819eba1b67a122882badce3a74c9a8a",
  "rtci_ffi.aarch64-apple-darwin.dylib":
    "b02cda96c137686ee28a7a048fa6f468651fa8b12087d6df5e3b3f7414e834e7",
  "rtci_ffi.x86_64-apple-darwin.dylib":
    "4bbb58817e49020dcc27645aa9a3a2985bdcb537a97f75f2d0419a55752b5925",
  "rtci_ffi.aarch64-unknown-linux-gnu.so":
    "b9a644cc4f89aa45b87b0def289a84e4c34d06cdd2e25c31811cee91c10e2509",
  "rtci_ffi.x86_64-unknown-linux-gnu.so":
    "3bd210bb7f7219634e9f99c0cc774c0fad5f91073cf6e2f01d68f0b706b4cb33",
  "rtci_ffi.x86_64-pc-windows-msvc.dll":
    "85c3e906c679043562d46a8e5513aaf95f91912d5ef8f588ec1242462a16df51",
});

/** The library's file name for a target (`Deno.build.target`), as the
 * generated bindings open it. */
export function libraryFileName(
  target: string = Deno.build.target,
  os: string = Deno.build.os,
): string {
  const ext = ({ windows: "dll", darwin: "dylib" } as Record<string, string>)[
    os
  ] ?? "so";
  return `rtci_ffi.${target}.${ext}`;
}

/** The targets the release has a prebuilt library for. */
export const RELEASE_TARGETS: readonly string[] = Object.freeze(
  Object.keys(PINNED_SHA256)
    .map((name) => /^rtci_ffi\.(.+)\.(?:so|dylib|dll)$/.exec(name)?.[1])
    .filter((target): target is string => target !== undefined),
);

/** The OS of a target triple, as `Deno.build.os` names it. */
export function targetOs(target: string): string {
  if (target.includes("-apple-darwin")) return "darwin";
  if (target.includes("-windows")) return "windows";
  return "linux";
}

/** The files a target needs: the library and the two bindings modules. */
export function releaseFiles(
  target: string = Deno.build.target,
  os: string = targetOs(target),
): string[] {
  return [libraryFileName(target, os), BINDINGS_FILE, RUST_TYPE_FILE];
}

/** The lowercase hex SHA-256 of `bytes`. */
export async function sha256Hex(
  bytes: Uint8Array<ArrayBuffer>,
): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}
