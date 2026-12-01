// Copyright 2026 Brainwires. MIT license.

/**
 * The shim in one line, in the main module or a worker:
 *
 * ```ts
 * import "./auxiliary-js/opfs/auto.ts";
 * const root = await navigator.storage.getDirectory();
 * ```
 *
 * `install()` with its defaults: the origin folder from `OPFS_DIR`, else
 * `$DENO_DIR/location_data/opfs/<hash of --location's origin, else the main
 * module>` (run with `--allow-env=DENO_DIR,OPFS_DIR` and `--allow-read` /
 * `--allow-write` of the folder). A worker has no storage key of its own:
 * set `OPFS_DIR`, or call `install({ dir })` from mod.ts in it instead. To
 * pass the folder or the storage key in code, call `install()` yourself.
 *
 * @module
 */

import { install, type ShimOpfs } from "./mod.ts";

/** The installed API (`opfs.dispose()` removes the globals again). */
export const opfs: ShimOpfs = install();
