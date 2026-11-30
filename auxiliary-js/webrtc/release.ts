// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// The one rtci-ffi release this shim is written for, and the SHA-256 of
// every file of it the shim opens or imports. The digests are pinned here,
// in code, so a library or bindings file that differs by one byte from the
// published release is refused before it is opened (library.ts) or written
// (fetch.ts). Moving to another release is a change to this file: its
// version, and the digests from the release's `<file>.sha256` assets (or its
// `SHA256SUMS`).

/** The rtci-ffi release (https://github.com/Brainwires/rtci-ffi). */
export const RTCI_FFI_VERSION = "0.1.0";

/** What the library's `buildId()` must return. */
export const EXPECTED_BUILD_ID = `rtci-ffi/${RTCI_FFI_VERSION}`;

/** Where the release's assets are downloaded from (fetch.ts). */
export const RELEASE_BASE_URL =
  `https://github.com/Brainwires/rtci-ffi/releases/download/v${RTCI_FFI_VERSION}/`;

/** The generated bindings (dodo-bindgen); `rtci_ffi.ts` imports
 * `rust_type.ts` and opens the library beside itself. */
export const BINDINGS_FILE = "rtci_ffi.ts";
export const RUST_TYPE_FILE = "rust_type.ts";

/** SHA-256 (hex) of every file of rtci-ffi v0.1.0 the shim uses, from the
 * release's `.sha256` assets and `SHA256SUMS`. */
export const PINNED_SHA256: Readonly<Record<string, string>> = Object.freeze({
  "rtci_ffi.ts":
    "4a35a1e96eb5d5d65cbdc227e89fbb82ebf9f1b1e93bcecfe97a3f127017632e",
  "rust_type.ts":
    "3390361cef33d6484bba1d08bb23429bd819eba1b67a122882badce3a74c9a8a",
  "rtci_ffi.aarch64-apple-darwin.dylib":
    "49acc3282de17be14ad061982165e04115fb8a31e56712c81d8daace6cce2ff2",
  "rtci_ffi.x86_64-apple-darwin.dylib":
    "1aef3b81ad6d04a898f571ae52016b6192060c5302b583018499ecda42e32278",
  "rtci_ffi.aarch64-unknown-linux-gnu.so":
    "ee25d6def957c011be5f004f16f47ff825930fe9235cfa76628b440e0e4d643f",
  "rtci_ffi.x86_64-unknown-linux-gnu.so":
    "a98906b317c4d500726457d0c69cab9a13341a4581707b504f1e2aa241a6063f",
  "rtci_ffi.x86_64-pc-windows-msvc.dll":
    "97c134ef0e649113eb30abf4404c5bc5cc603d3e976cea87f0948da70343eea1",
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
