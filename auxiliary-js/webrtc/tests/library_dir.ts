// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// The real-library tests take rtci-ffi v0.3.1 from the directory in
// RTCI_FFI_DIR (tools/fetch_library.ts downloads it), read with
// --allow-env=RTCI_FFI_DIR. The shim reads the same variable as its default
// directory, so the tests (and their workers) call load() / install() with
// no `dir`. Unset, every real-library test is skipped, and an ignored test
// says why.

import { directoryUrl, LIBRARY_DIR_ENV } from "../library.ts";
import { libraryFileName } from "../release.ts";

function readLibraryDir(): string | undefined {
  try {
    const { state } = Deno.permissions.querySync({
      name: "env",
      variable: LIBRARY_DIR_ENV,
    });
    if (state !== "granted") return undefined;
    const value = Deno.env.get(LIBRARY_DIR_ENV);
    return value === undefined || value === "" ? undefined : value;
  } catch {
    return undefined;
  }
}

/** RTCI_FFI_DIR, when it is set and readable. */
export const LIBRARY_DIR: string | undefined = readLibraryDir();

/** The library file in LIBRARY_DIR (for the `ffi` permission query). */
export const LIBRARY_URL: URL | undefined = LIBRARY_DIR === undefined
  ? undefined
  : new URL(libraryFileName(), directoryUrl(LIBRARY_DIR));

/** With no LIBRARY_DIR, registers one ignored test naming the reason. */
export function noteSkipped(file: string): void {
  if (LIBRARY_DIR !== undefined) return;
  Deno.test({
    name:
      `${file}: skipped, ${LIBRARY_DIR_ENV} is unset (download rtci-ffi with tools/fetch_library.ts, then run with ${LIBRARY_DIR_ENV}=<dir> and --allow-env=${LIBRARY_DIR_ENV})`,
    ignore: true,
    fn() {},
  });
}
