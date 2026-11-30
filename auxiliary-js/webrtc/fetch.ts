// Copyright 2026 Brainwires. MIT OR Apache-2.0.

/**
 * Downloads rtci-ffi v0.2.0 (the library for one or more targets, and its
 * generated bindings) from the GitHub release into a directory, checking
 * every file against the SHA-256 pinned in release.ts before it is written.
 * Nothing downloaded is imported, opened or run here; nothing is downloaded
 * unless this function is called (`mod.ts` / `auto.ts` never do).
 *
 * ```ts
 * import { fetchLibrary } from "./fetch.ts";
 * await fetchLibrary({ dir: "./rtci-ffi" });
 * ```
 *
 * Permissions: `--allow-net=github.com,release-assets.githubusercontent.com,objects.githubusercontent.com`
 * (the release download redirects to GitHub's asset host) and
 * `--allow-read=<dir> --allow-write=<dir>`. `tools/fetch_library.ts` is
 * the same as a command.
 *
 * @module
 */

import { directoryUrl, LibraryError, resolveLibraryDir } from "./library.ts";
import {
  PINNED_SHA256,
  RELEASE_BASE_URL,
  RELEASE_TARGETS,
  releaseFiles,
  RTCI_FFI_VERSION,
  sha256Hex,
} from "./release.ts";

export interface FetchLibraryOptions {
  /** Where to write the files (created if missing). Default: as `load()`:
   * the `RTCI_FFI_DIR` environment variable. */
  dir?: string | URL;
  /** The targets to download a library for: target triples, or `"all"`.
   * Default: this process's `Deno.build.target`. */
  targets?: readonly string[] | "all";
  /** Tests: the `fetch` to download with. */
  fetch?: typeof fetch;
  /** Tests: the release URL the file names are resolved against. */
  baseUrl?: string;
}

export interface FetchLibraryResult {
  /** The directory written. */
  dir: URL;
  /** The files downloaded and written. */
  downloaded: string[];
  /** The files already present with the pinned digest (left alone). */
  present: string[];
}

async function readIfPresent(
  url: URL,
): Promise<Uint8Array<ArrayBuffer> | undefined> {
  try {
    return await Deno.readFile(url);
  } catch (error) {
    if (error instanceof Deno.errors.NotFound) return undefined;
    throw error;
  }
}

/** Downloads the files of rtci-ffi v0.2.0 that `dir` lacks (or holds with
 * other bytes), verifies each against its pinned SHA-256, then writes them.
 * A download that doesn't match its pin throws a `LibraryError`, and then
 * no file is written. */
export async function fetchLibrary(
  options: FetchLibraryOptions = {},
): Promise<FetchLibraryResult> {
  const dir = options.dir === undefined
    ? resolveLibraryDir()
    : directoryUrl(options.dir);
  const targets = options.targets === "all"
    ? RELEASE_TARGETS
    : options.targets ?? [Deno.build.target];
  for (const target of targets) {
    if (!RELEASE_TARGETS.includes(target)) {
      throw new LibraryError(
        `rtci-ffi v${RTCI_FFI_VERSION} has no prebuilt library for ${target} (prebuilt targets: ${
          RELEASE_TARGETS.join(", ")
        })`,
      );
    }
  }
  const names = [...new Set(targets.flatMap((t) => releaseFiles(t)))];
  const doFetch = options.fetch ?? globalThis.fetch;
  const base = options.baseUrl ?? RELEASE_BASE_URL;

  const present: string[] = [];
  const pending = new Map<string, Uint8Array<ArrayBuffer>>();
  for (const name of names) {
    const expected = PINNED_SHA256[name];
    const existing = await readIfPresent(new URL(name, dir));
    if (existing !== undefined && await sha256Hex(existing) === expected) {
      present.push(name);
      continue;
    }
    const url = new URL(name, base);
    const response = await doFetch(url, { redirect: "follow" });
    if (!response.ok) {
      await response.body?.cancel();
      throw new LibraryError(
        `downloading ${url.href} failed: HTTP ${response.status}`,
      );
    }
    const bytes = new Uint8Array(await response.arrayBuffer());
    const actual = await sha256Hex(bytes);
    if (actual !== expected) {
      throw new LibraryError(
        `${url.href} is not rtci-ffi v${RTCI_FFI_VERSION}'s ${name} (SHA-256 ${actual}, pinned ${expected}); nothing was written`,
      );
    }
    pending.set(name, bytes);
  }

  await Deno.mkdir(dir, { recursive: true });
  for (const [name, bytes] of pending) {
    // Written beside, then renamed over: a reader never sees half a file.
    const partial = new URL(`${name}.partial`, dir);
    await Deno.writeFile(partial, bytes);
    await Deno.rename(partial, new URL(name, dir));
  }
  return { dir, downloaded: [...pending.keys()], present };
}
