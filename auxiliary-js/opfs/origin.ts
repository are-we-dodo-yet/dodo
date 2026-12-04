// Copyright 2026 Brainwires. MIT license.

// The origin folder: where front end B keeps an origin's files. The fork
// puts them in `<DENO_DIR>/location_data/opfs/<SHA-256 hex of the storage
// key>` (cli/lib/worker.rs, `get_opfs_dir_for_key`, the same hash as
// `get_cache_storage_dir_for_key`), and so does the shim, so both runtimes
// share an origin's tree. The storage key is `--location`'s origin, else
// the main module (the fork takes a deno.json's URL before the main module;
// the shim can't see it, so pass `storageKey` for that).
//
// Environment variables are read only when `--allow-env` grants them (a
// query, never a prompt); one that isn't granted counts as unset.

/** Names the origin folder itself, overriding the storage key. */
export const OPFS_DIR_ENV = "OPFS_DIR";
/** Deno's cache folder; its `location_data/opfs/` holds the origins. */
export const DENO_DIR_ENV = "DENO_DIR";

export interface OriginOptions {
  /** The origin folder itself (a path or a `file:` URL). Default:
   * `OPFS_DIR`, else `<DENO_DIR>/location_data/opfs/<hash of storageKey>`. */
  dir?: string | URL;
  /** The storage key whose folder to use (`null`: none, so `getDirectory()`
   * rejects with `SecurityError`). Default: `--location`'s origin, else the
   * main module; none in a worker. */
  storageKey?: string | null;
  /** Deno's cache folder (a path or a `file:` URL). Default: `DENO_DIR`,
   * else Deno's default (`HOME`'s, `XDG_CACHE_HOME`, `LOCALAPPDATA`). */
  denoDir?: string | URL;
}

/** How the origin folder was chosen. */
export type OriginSource =
  | "option:dir"
  | "env:OPFS_DIR"
  | "option:storageKey"
  | "location"
  | "mainModule"
  | "none";

export interface Origin {
  /** Whether there is an origin folder (`fs.available()`). */
  readonly available: boolean;
  /** How it was chosen. */
  readonly source: OriginSource;
  /** The storage key, when the folder comes from one. */
  readonly storageKey: string | null;
  /** Why there is none (for `source: "none"`). */
  readonly reason?: string;
  /** The folder's path: resolved once, on first use. Rejects (a
   * `Deno.errors.NotCapable`) when Deno's cache folder can't be found. */
  folder(): Promise<string>;
}

const SEP = Deno.build.os === "windows" ? "\\" : "/";

/** `parts` joined with the platform's separator. */
export function joinPath(...parts: string[]): string {
  let out = parts[0];
  for (let i = 1; i < parts.length; i++) {
    out = out.endsWith("/") || out.endsWith("\\")
      ? out + parts[i]
      : out + SEP + parts[i];
  }
  return out;
}

function pathOf(value: string | URL): string {
  if (value instanceof URL || value.startsWith("file:")) {
    const url = new URL(value);
    if (url.protocol !== "file:") {
      throw new TypeError(`Not a file path or file: URL: ${url.href}`);
    }
    let path = decodeURIComponent(url.pathname);
    if (Deno.build.os === "windows") {
      // file:///C:/x -> C:\x; file://server/share/x -> \\server\share\x
      path = url.hostname
        ? `\\\\${url.hostname}${path.replaceAll("/", "\\")}`
        : path.slice(1).replaceAll("/", "\\");
    }
    return path;
  }
  if (value === "") throw new TypeError("An empty path");
  return value;
}

/** An environment variable, when `--allow-env` grants it (never a prompt);
 * `undefined` when unset, empty or not granted. */
export function grantedEnv(name: string): string | undefined {
  try {
    const { state } = Deno.permissions.querySync({
      name: "env",
      variable: name,
    });
    if (state !== "granted") return undefined;
    return Deno.env.get(name) || undefined;
  } catch {
    return undefined;
  }
}

/** The storage key the fork would use for this program, as far as a shim
 * can tell: `--location`'s origin (none for an opaque one), else the main
 * module. A worker has neither of its own (its `location` and
 * `Deno.mainModule` are the worker's), so it gets none. */
export function defaultStorageKey(
  g: object = globalThis,
): { key: string | null; source: OriginSource; reason?: string } {
  const scope = (g as { WorkerGlobalScope?: unknown }).WorkerGlobalScope;
  if (typeof scope === "function" && g instanceof scope) {
    return {
      key: null,
      source: "none",
      reason:
        `a worker has no storage key of its own: pass dir or storageKey to install(), or set ${OPFS_DIR_ENV}`,
    };
  }
  let location: { origin?: string } | undefined;
  try {
    location = (g as { location?: { origin?: string } }).location;
  } catch {
    // Deno without --location: reading `location` throws.
    location = undefined;
  }
  if (location !== undefined && location !== null) {
    const origin = location.origin;
    if (typeof origin === "string" && origin !== "null") {
      return { key: origin, source: "location" };
    }
    // An opaque origin: no storage key, as the fork decides.
    return {
      key: null,
      source: "none",
      reason: "--location has an opaque origin",
    };
  }
  let mainModule: string | undefined;
  try {
    mainModule = Deno.mainModule;
  } catch {
    mainModule = undefined;
  }
  if (mainModule) return { key: mainModule, source: "mainModule" };
  return {
    key: null,
    source: "none",
    reason: "the program has no --location and no main module",
  };
}

/** Deno's cache folder, as deno_cache_dir's `resolve_deno_dir` finds it:
 * `DENO_DIR`, else the OS cache folder's `deno`, else `~/.deno`. `null`
 * when none of the variables it needs is granted. */
export function defaultDenoDir(): string | null {
  const denoDir = grantedEnv(DENO_DIR_ENV);
  if (denoDir !== undefined) return denoDir;
  const home = grantedEnv(Deno.build.os === "windows" ? "USERPROFILE" : "HOME");
  switch (Deno.build.os) {
    case "darwin":
      if (home !== undefined) {
        return joinPath(home, "Library", "Caches", "deno");
      }
      break;
    case "windows": {
      const local = grantedEnv("LOCALAPPDATA");
      if (local !== undefined) return joinPath(local, "deno");
      break;
    }
    default: {
      const xdg = grantedEnv("XDG_CACHE_HOME");
      if (xdg !== undefined && xdg.startsWith("/")) {
        return joinPath(xdg, "deno");
      }
      if (home !== undefined) return joinPath(home, ".cache", "deno");
    }
  }
  return home === undefined ? null : joinPath(home, ".deno");
}

/** The SHA-256 of `key`'s UTF-8 bytes, as lowercase hex (`checksum::gen`). */
export async function storageKeyHash(
  key: string,
  subtle: SubtleCrypto = crypto.subtle,
): Promise<string> {
  const digest = new Uint8Array(
    await subtle.digest("SHA-256", new TextEncoder().encode(key)),
  );
  let hex = "";
  for (const byte of digest) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

/** `<denoDir>/location_data/opfs/<hash of key>`. */
export async function opfsDirForKey(
  denoDir: string,
  key: string,
): Promise<string> {
  return joinPath(
    denoDir,
    "location_data",
    "opfs",
    await storageKeyHash(key),
  );
}

function cacheFolderMissing(): Error {
  const vars = Deno.build.os === "windows"
    ? "DENO_DIR or LOCALAPPDATA"
    : Deno.build.os === "darwin"
    ? "DENO_DIR or HOME"
    : "DENO_DIR, or HOME (and XDG_CACHE_HOME when it is set)";
  return new Deno.errors.NotCapable(
    `The origin private file system can't find Deno's cache folder: grant --allow-env=${vars} to read it, or set ${OPFS_DIR_ENV} (granted with --allow-env=${OPFS_DIR_ENV}), or pass dir to install()`,
  );
}

/** Decides the origin folder. Everything but the hash is decided now, so
 * `available` is known synchronously; the path itself on first use. */
export function resolveOrigin(
  options: OriginOptions = {},
  g: object = globalThis,
): Origin {
  const fixed = (
    path: string,
    source: OriginSource,
    storageKey: string | null = null,
  ): Origin => {
    const folder = Promise.resolve(path);
    return {
      available: true,
      source,
      storageKey,
      folder: () => folder,
    };
  };
  const none = (reason: string): Origin => ({
    available: false,
    source: "none",
    storageKey: null,
    reason,
    folder: () =>
      Promise.reject(
        new Deno.errors.NotCapable(
          `This program has no origin private file system: ${reason}`,
        ),
      ),
  });
  if (options.dir !== undefined) {
    return fixed(pathOf(options.dir), "option:dir");
  }
  let key: string | null;
  let source: OriginSource;
  if (options.storageKey !== undefined) {
    if (options.storageKey === null) {
      return none("storageKey is null");
    }
    key = options.storageKey;
    source = "option:storageKey";
  } else {
    const fromEnv = grantedEnv(OPFS_DIR_ENV);
    if (fromEnv !== undefined) return fixed(fromEnv, "env:OPFS_DIR");
    const found = defaultStorageKey(g);
    if (found.key === null) return none(found.reason ?? "no storage key");
    key = found.key;
    source = found.source;
  }
  const denoDir = options.denoDir !== undefined
    ? pathOf(options.denoDir)
    : defaultDenoDir();
  let folder: Promise<string> | undefined;
  const storageKey = key;
  return {
    available: true,
    source,
    storageKey,
    folder() {
      if (folder === undefined) {
        folder = denoDir === null
          ? Promise.reject(cacheFolderMissing())
          : opfsDirForKey(denoDir, storageKey);
        // Handled by each caller; keep an early rejection quiet.
        folder.catch(() => {});
      }
      return folder;
    },
  };
}
