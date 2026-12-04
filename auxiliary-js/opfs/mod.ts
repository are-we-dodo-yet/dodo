// Copyright 2026 Brainwires. MIT license.

/**
 * The Origin Private File System for Dodo (and any Deno runtime without a
 * built-in one): `navigator.storage` (`getDirectory()`, `estimate()`,
 * `persist()`, `persisted()`), `FileSystemHandle`,
 * `FileSystemDirectoryHandle`, `FileSystemFileHandle` and
 * `FileSystemWritableFileStream`, over the public `Deno.*` file APIs: no
 * runtime change, no native code. The classes are the Denext-Deno fork's
 * own (`vendor/01_opfs.js`), so a tree written by either runtime reads the
 * same in the other.
 *
 * ```ts
 * import { install } from "./auxiliary-js/opfs/mod.ts";
 * install();
 * const root = await navigator.storage.getDirectory();
 * ```
 *
 * Or in one line: `import "./auxiliary-js/opfs/auto.ts";`.
 *
 * The origin folder is `$DENO_DIR/location_data/opfs/<SHA-256 of the
 * storage key>` (the fork's), the key being `--location`'s origin, else the
 * main module; `OPFS_DIR` (or `install({ dir })`) names another. Run with
 * `--allow-read=<folder> --allow-write=<folder> --allow-env=DENO_DIR,OPFS_DIR`:
 * the shim uses this program's own permissions (README.md). `estimate()`
 * also needs `--allow-sys=statfs`.
 *
 * @module
 */

import opfsScript from "./vendor/01_opfs.js";
import { createEnv, DELTAS, type EnvOptions } from "./env.ts";
import { createDenoFs, type OpfsFs } from "./fs.ts";
import { type Origin, type OriginOptions, resolveOrigin } from "./origin.ts";

export { DELTAS, isWorkerScope } from "./env.ts";
export {
  checkedComponents,
  createDenoFs,
  isEncodedName,
  MAX_NAME_BYTES,
  type OpfsFs,
} from "./fs.ts";
export {
  DENO_DIR_ENV,
  OPFS_DIR_ENV,
  type Origin,
  type OriginOptions,
  type OriginSource,
  resolveOrigin,
  storageKeyHash,
} from "./origin.ts";

// deno-lint-ignore no-explicit-any
type Any = any;

/** The globals `install()` defines (and `navigator.storage`). */
export const GLOBAL_NAMES = Object.freeze(
  [
    "StorageManager",
    "FileSystemHandle",
    "FileSystemFileHandle",
    "FileSystemDirectoryHandle",
    "FileSystemWritableFileStream",
  ] as const,
);

export type GlobalName = (typeof GLOBAL_NAMES)[number];

export interface LoadOptions extends OriginOptions, EnvOptions {}

export interface InstallOptions extends LoadOptions {
  /** Replace globals that already exist (a runtime's built-in OPFS, such as
   * the Denext-Deno fork's). Default `false`: they are left alone. */
  replace?: boolean;
}

export interface ShimOpfs {
  /** `navigator.storage`: the `StorageManager`. */
  storage: Any;
  /** The classes by name. */
  classes: Readonly<Record<GlobalName, Any>>;
  /** Where the origin folder comes from (`origin.folder()` is its path). */
  origin: Origin;
  /** The name encoding on disk (for tests and tools). */
  encodeName(name: string): string;
  decodeName(encoded: string): string | null;
  /** The globals `install()` defined (empty for `load()`). */
  installed: readonly string[];
  /** Front end B's known differences from the built-in OPFS. */
  deltas: readonly string[];
  /** Removes the globals `install()` defined. */
  dispose(): void;
}

/** The factory over any `fs` (tests use one rooted elsewhere). */
export function build(
  fs: OpfsFs,
  origin: Origin,
  options: EnvOptions = {},
): ShimOpfs {
  const instance = opfsScript.createOpfs(fs, createEnv(options));
  const classes: Record<string, Any> = {};
  for (const name of GLOBAL_NAMES) classes[name] = instance[name];
  const api: ShimOpfs = {
    storage: instance.storage,
    classes: Object.freeze(classes) as ShimOpfs["classes"],
    origin,
    encodeName: instance.encodeName,
    decodeName: instance.decodeName,
    installed: Object.freeze([]),
    deltas: DELTAS,
    dispose() {},
  };
  return api;
}

/** Builds the API over the origin folder without touching any global. */
export function load(options: LoadOptions = {}): ShimOpfs {
  const origin = resolveOrigin(options);
  return build(createDenoFs(origin), origin, options);
}

/** Defines the globals (non-enumerable, as the runtime's) and
 * `navigator.storage`, where they are missing (or all of them with
 * `replace`). */
export function install(options: InstallOptions = {}): ShimOpfs {
  const api = load(options);
  const g = globalThis as Any;
  const installed: string[] = [];
  const previous = new Map<string, PropertyDescriptor | undefined>();
  for (const name of GLOBAL_NAMES) {
    const before = Object.getOwnPropertyDescriptor(g, name);
    if (before !== undefined && !options.replace) continue;
    try {
      Object.defineProperty(g, name, {
        value: api.classes[name],
        writable: true,
        enumerable: false,
        configurable: true,
      });
    } catch {
      // A frozen or non-configurable global.
      continue;
    }
    previous.set(name, before);
    installed.push(name);
  }
  // navigator.storage: an own accessor on this global's navigator (a
  // runtime defines it on Navigator.prototype); dispose() removes it.
  const navigator = g.navigator;
  let storageDone: false | { before?: PropertyDescriptor } = false;
  if (navigator !== undefined && navigator !== null) {
    const before = Object.getOwnPropertyDescriptor(navigator, "storage");
    const present = before !== undefined || "storage" in navigator;
    if (!present || options.replace) {
      try {
        Object.defineProperty(navigator, "storage", {
          get: () => api.storage,
          enumerable: true,
          configurable: true,
        });
        storageDone = { before };
        installed.push("navigator.storage");
      } catch {
        // A frozen navigator.
      }
    }
  }
  return {
    ...api,
    installed: Object.freeze([...installed]),
    dispose() {
      for (const [name, before] of previous) {
        if (before === undefined) delete g[name];
        else Object.defineProperty(g, name, before);
      }
      if (storageDone) {
        if (storageDone.before === undefined) delete navigator.storage;
        else Object.defineProperty(navigator, "storage", storageDone.before);
      }
    },
  };
}
