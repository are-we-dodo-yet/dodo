// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// Loading rtci-ffi: the library (`rtci_ffi.<target>.<so|dylib|dll>`) and its
// generated bindings (`rtci_ffi.ts`, `rust_type.ts`) sit together in one
// directory, as the release publishes them. Before anything is imported or
// opened, each of the three files is read and its SHA-256 compared with the
// digest pinned in release.ts for rtci-ffi v0.3.1; one mismatch refuses the
// load. After the bindings open the library, its `buildId()` must be
// `rtci-ffi/0.3.1`.
//
// Neither check makes the library a sandbox: `--allow-ffi` gives it full
// native rights. The digests guard against a corrupt, mismatched or swapped
// download; they can't guard against someone who can write the directory
// between the check and the open, so keep it writable only by you.

import { type RawEngine, readBuildId } from "./engine_abi.ts";
import {
  BINDINGS_FILE,
  EXPECTED_BUILD_ID,
  PINNED_SHA256,
  RELEASE_TARGETS,
  releaseFiles,
  RTCI_FFI_VERSION,
  sha256Hex,
} from "./release.ts";

export { EXPECTED_BUILD_ID, libraryFileName } from "./release.ts";

/** The environment variable naming the default library directory. */
export const LIBRARY_DIR_ENV = "RTCI_FFI_DIR";

export interface LibraryOptions {
  /** The directory holding `rtci_ffi.<target>.<ext>`, `rtci_ffi.ts` and
   * `rust_type.ts` of rtci-ffi v0.3.1 (a path or a `file:` URL). Default:
   * the `RTCI_FFI_DIR` environment variable, read only when
   * `--allow-env=RTCI_FFI_DIR` (or a wider grant) allows it without a
   * prompt. */
  dir?: string | URL;
}

/** The generated module's exports the shim uses. */
export interface RtciFfiModule {
  Engine: {
    /** An engine thread of its own. */
    new (options: string): RawEngine;
    /** A handle on the process-wide engine (shared with workers). */
    shared(options: string): RawEngine;
  };
  buildId(out: Uint8Array<ArrayBuffer>, cap: number): number;
}

export class LibraryError extends Error {
  constructor(message: string) {
    super(`rtci-ffi: ${message}`);
    this.name = "LibraryError";
  }
}

/** A local path (absolute, relative to the working directory, or a Windows
 * drive path) or a `file:` URL, as a directory URL (trailing slash). */
export function directoryUrl(spec: string | URL): URL {
  let url: URL;
  if (spec instanceof URL) {
    url = new URL(spec.href);
  } else if (/^[a-z][a-z0-9+.-]+:\/\//i.test(spec)) {
    // A URL with a scheme of two or more letters (`C:\` is a drive path).
    url = new URL(spec);
  } else {
    let path = spec.replaceAll("\\", "/");
    const absolute = path.startsWith("/") || /^[a-z]:\//i.test(path);
    if (!absolute) {
      path = `${Deno.cwd().replaceAll("\\", "/").replace(/\/$/, "")}/${path}`;
    }
    url = new URL("file:///");
    url.pathname = /^[a-z]:\//i.test(path) ? `/${path}` : path;
  }
  if (url.protocol !== "file:") {
    throw new LibraryError(
      `the library directory must be local (got ${url.href}): download the release first (tools/fetch_library.ts)`,
    );
  }
  if (!url.pathname.endsWith("/")) url.pathname += "/";
  return url;
}

/** `RTCI_FFI_DIR` when it can be read without a prompt and is set. */
function libraryDirFromEnv(): string | undefined {
  try {
    const state = Deno.permissions.querySync({
      name: "env",
      variable: LIBRARY_DIR_ENV,
    }).state;
    if (state !== "granted") return undefined;
    const value = Deno.env.get(LIBRARY_DIR_ENV);
    return value === undefined || value === "" ? undefined : value;
  } catch {
    return undefined;
  }
}

/** The library directory: `dir`, else `RTCI_FFI_DIR`. */
export function resolveLibraryDir(dir?: string | URL): URL {
  const spec = dir ?? libraryDirFromEnv();
  if (spec === undefined) {
    throw new LibraryError(
      `no library directory: pass \`dir\`, or set ${LIBRARY_DIR_ENV} (and grant --allow-env=${LIBRARY_DIR_ENV}) to a directory holding rtci-ffi v${RTCI_FFI_VERSION} (tools/fetch_library.ts downloads it)`,
    );
  }
  return directoryUrl(spec);
}

/** Reads each of `names` in `dir` and compares its SHA-256 with
 * `digests[name]`; throws a `LibraryError` on a missing file, a file with
 * no pinned digest, or a mismatch. `read` and `digests` are for tests. */
export async function verifyFiles(
  dir: URL,
  names: readonly string[],
  digests: Readonly<Record<string, string>> = PINNED_SHA256,
  read: (url: URL) => Promise<Uint8Array<ArrayBuffer>> = Deno.readFile,
): Promise<void> {
  for (const name of names) {
    const expected = Object.hasOwn(digests, name) ? digests[name] : undefined;
    if (expected === undefined) {
      throw new LibraryError(
        `rtci-ffi v${RTCI_FFI_VERSION} has no ${name} (prebuilt targets: ${
          RELEASE_TARGETS.join(", ")
        })`,
      );
    }
    const url = new URL(name, dir);
    let bytes: Uint8Array<ArrayBuffer>;
    try {
      bytes = await read(url);
    } catch (error) {
      if (error instanceof Deno.errors.NotFound) {
        throw new LibraryError(
          `${name} is missing from ${dir.pathname} (tools/fetch_library.ts downloads rtci-ffi v${RTCI_FFI_VERSION})`,
        );
      }
      throw error;
    }
    const actual = await sha256Hex(bytes);
    if (actual !== expected) {
      throw new LibraryError(
        `${url.pathname} is not rtci-ffi v${RTCI_FFI_VERSION}'s ${name} (SHA-256 ${actual}, pinned ${expected}); refusing to load it`,
      );
    }
  }
}

/** Checks the directory's library and bindings against the pinned digests;
 * returns the bindings' URL. */
export async function verifyLibrary(
  options: LibraryOptions = {},
): Promise<{ dir: URL; bindings: URL }> {
  const dir = resolveLibraryDir(options.dir);
  await verifyFiles(dir, releaseFiles());
  return { dir, bindings: new URL(BINDINGS_FILE, dir) };
}

/** Verifies, opens and version-checks the library. */
export async function loadLibrary(
  options: LibraryOptions = {},
): Promise<RtciFfiModule> {
  const { bindings } = await verifyLibrary(options);
  const mod = await import(bindings.href) as RtciFfiModule;
  const id = readBuildId((out, cap) => mod.buildId(out, cap));
  if (id !== EXPECTED_BUILD_ID) {
    throw new LibraryError(
      `the library is ${id}, this shim needs ${EXPECTED_BUILD_ID}`,
    );
  }
  return mod;
}
