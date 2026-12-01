// Copyright 2026 Brainwires. MIT license.

// Front end B's `env`: what the shared factory needs besides its `fs` (the
// list is the header comment of vendor/01_opfs.js), built from public
// globals only, plus the vendored primordials and webidl. The known
// differences from front end A (the fork's built-in ext/opfs) are listed in
// DELTAS (and the README).

import * as types from "node:util/types";
import makePrimordials from "./vendor/00_primordials.js";
import makeWebidl from "./vendor/00_webidl.js";

/** Where front end B differs from front end A (README "Differences from the
 * built-in OPFS"). */
export const DELTAS: readonly string[] = Object.freeze([
  "Grants: the origin folder is read and written with the program's own permissions (--allow-read and --allow-write of the folder); the built-in OPFS needs none.",
  "Storage key: --location's origin, else the main module. The built-in OPFS takes a deno.json's URL before the main module; pass storageKey or dir (or set OPFS_DIR) to share its folder.",
  "Workers: a worker's Deno.mainModule and location are its own, so a worker has no storage key of its own; give it dir or storageKey (or OPFS_DIR), else getDirectory() rejects with SecurityError.",
  "Handles can't go through postMessage or structuredClone: a shim can't extend structured clone. Each worker calls getDirectory() itself.",
  "Symlink checks are lstat-then-act over the public file APIs (no O_NOFOLLOW): a program that can write the folder can race them.",
  "fetch, File, Blob, DOMException, streams and crypto are the globals as they were when the shim was loaded (the built-in OPFS uses the runtime's internal ones, which an app can't replace).",
  "primordials are captured when the shim is loaded: built-ins an app changed before that are seen changed.",
  "core.decode is TextDecoder with ignoreBOM (a leading U+FEFF is kept, as the runtime's decode keeps it).",
  "webidl's isProxy and the ArrayBuffer checks come from node:util/types.",
]);

// deno-lint-ignore no-explicit-any
type Any = any;

/** A fresh capture of the built-ins (the vendored 00_primordials.js run over
 * a shadow of the global object, so the real one is never written). */
export function capturePrimordials(): Any {
  const shadow = Object.create(globalThis, {
    __bootstrap: { value: undefined, writable: true, configurable: true },
  });
  makePrimordials(shadow);
  return shadow.__bootstrap.primordials;
}

/** The vendored webidl over `primordials` and a private `internals`. */
export function createWebidl(primordials: Any, internals: object): Any {
  return makeWebidl({
    primordials,
    internals,
    core: {
      isArrayBuffer: types.isArrayBuffer,
      isDataView: types.isDataView,
      isSharedArrayBuffer: types.isSharedArrayBuffer,
      isTypedArray: types.isTypedArray,
      isProxy: types.isProxy,
    },
  });
}

/** Whether this global object is a worker's. */
export function isWorkerScope(g: object = globalThis): boolean {
  const scope = (g as { WorkerGlobalScope?: unknown }).WorkerGlobalScope;
  return typeof scope === "function" && g instanceof scope;
}

export interface EnvOptions {
  /** The most `estimate()` reports as the quota, in bytes (default: no bound
   * but the volume's free space, as the built-in OPFS). */
  quotaCap?: number;
}

/** The env for `createOpfs(fs, env)`. */
export function createEnv(options: EnvOptions = {}): Any {
  const g = globalThis as Any;
  const primordials = capturePrimordials();
  const webidl = createWebidl(primordials, {});
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { ignoreBOM: true });
  // Captured now: the shim keeps working if the app replaces a global later.
  const {
    DOMException,
    File,
    Blob,
    WritableStream,
    WritableStreamDefaultWriter,
    crypto,
  } = g;
  return Object.freeze({
    __proto__: null,
    primordials,
    core: Object.freeze({
      __proto__: null,
      encode: (text: string) => encoder.encode(text),
      decode: (bytes: Uint8Array) => decoder.decode(bytes),
      isAnyArrayBuffer: types.isAnyArrayBuffer,
      isDataView: types.isDataView,
    }),
    webidl,
    DOMException,
    File,
    BlobPrototype: Blob.prototype,
    WritableStream,
    WritableStreamDefaultWriter,
    crypto,
    // A worker's StorageManager has no persist() ([Exposed=Window]).
    isWorker: isWorkerScope(g),
    quotaCap: options.quotaCap ?? Number.MAX_SAFE_INTEGER,
  });
}
