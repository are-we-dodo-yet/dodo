// Copyright 2018-2026 the Deno authors. MIT license.

// The Origin Private File System's built-in front end.
// 01_opfs.js is a factory over an `fs` (the origin folder's files) and an
// `env` (everything else); its header comment describes both. This module
// passes the ops in lib.rs as `fs` (paths relative to the origin folder,
// checked and never through a symlink on the native side; files are
// `Deno.FsFile`s) and the runtime's internal modules as `env`, and makes the
// realm's instance once, on first use: `opfs()` is what
// `navigator.storage` and the File System globals read. Nothing runs at load
// but building the two objects.

/// <reference path="../../core/internal.d.ts" />

(function () {
const { core, internals, primordials } = __bootstrap;
const {
  op_opfs_available,
  op_opfs_estimate,
  op_opfs_lstat,
  op_opfs_mkdir,
  op_opfs_open,
  op_opfs_read_dir,
  op_opfs_remove,
  op_opfs_rename,
} = core.ops;
const {
  Date,
  NumberMAX_SAFE_INTEGER,
  ObjectFreeze,
  ObjectPrototypeIsPrototypeOf,
} = primordials;

// `core.loadExtScript` keeps what each module returned, so the getters load
// a module once, when the factory first reads one of its members.
const load = (specifier) => core.loadExtScript(specifier);
const fsMod = () => load("ext:deno_fs/30_fs.js");
const streams = () => load("ext:deno_web/06_streams.js");

const fs = ObjectFreeze({
  __proto__: null,
  available: () => op_opfs_available(),
  mkdir: (path, options) => op_opfs_mkdir(path, !!options?.recursive),
  readDir: (path) => op_opfs_read_dir(path),
  lstat: async (path) => {
    const stat = await op_opfs_lstat(path);
    return {
      __proto__: null,
      isFile: stat.isFile,
      isDirectory: stat.isDirectory,
      isSymlink: stat.isSymlink,
      size: stat.size,
      mtime: stat.mtime === null ? null : new Date(stat.mtime),
      ino: stat.ino,
    };
  },
  remove: (path, options) => op_opfs_remove(path, !!options?.recursive),
  rename: (from, to) => op_opfs_rename(from, to),
  open: async (path, options) => {
    const rid = await op_opfs_open(
      path,
      !!options?.read,
      !!options?.write,
      !!options?.create,
      !!options?.createNew,
      !!options?.truncate,
    );
    const { FsFile, fsFileConstructorKey } = fsMod();
    return new FsFile(rid, fsFileConstructorKey);
  },
  estimate: () => op_opfs_estimate(),
});

const env = ObjectFreeze({
  __proto__: null,
  primordials,
  core: ObjectFreeze({
    __proto__: null,
    encode: core.encode,
    decode: core.decode,
    isAnyArrayBuffer: core.isAnyArrayBuffer,
    isDataView: core.isDataView,
  }),
  get webidl() {
    return load("ext:deno_webidl/00_webidl.js");
  },
  get DOMException() {
    return load("ext:deno_web/01_dom_exception.js").DOMException;
  },
  get File() {
    return load("ext:deno_web/09_file.js").File;
  },
  get BlobPrototype() {
    return load("ext:deno_web/09_file.js").BlobPrototype;
  },
  get WritableStream() {
    return streams().WritableStream;
  },
  get WritableStreamDefaultWriter() {
    return streams().WritableStreamDefaultWriter;
  },
  get crypto() {
    return load("ext:deno_crypto/00_crypto.js").crypto;
  },
  // A worker's StorageManager has no persist() ([Exposed=Window]).
  get isWorker() {
    const { WorkerGlobalScope } = load("ext:deno_web/04_global_interfaces.js");
    return ObjectPrototypeIsPrototypeOf(
      WorkerGlobalScope.prototype,
      globalThis,
    );
  },
  // No bound but the volume's free space.
  quotaCap: NumberMAX_SAFE_INTEGER,
});

// `structuredClone` / `postMessage` throw a DataCloneError for these, at
// the top level and nested, as for the other platform objects of the runtime
// (ext/web's `markNotSerializable`). `StorageManager` isn't [Serializable];
// the handles are, but their serialization steps are not implemented yet:
// until then a handle must not clone as an empty object, which would read as
// a handle that lost its entry. `FileSystemWritableFileStream` is already
// refused as a `WritableStream`.
function createMarkedOpfs(otherFs) {
  const created = load("ext:deno_opfs/01_opfs.js").createOpfs(otherFs, env);
  const { markNotSerializable } = load("ext:deno_web/13_message_port.js");
  markNotSerializable(created.StorageManager.prototype);
  markNotSerializable(created.FileSystemHandle.prototype);
  markNotSerializable(created.FileSystemFileHandle.prototype);
  markNotSerializable(created.FileSystemDirectoryHandle.prototype);
  return created;
}

let instance;

function opfs() {
  if (instance === undefined) {
    instance = createMarkedOpfs(fs);
  }
  return instance;
}

// For tests: an instance over another `fs` (one with no storage key, or a
// custom `Deno.*`-shaped backend rooted at a temporary directory).
internals.opfsWithFs = (otherFs) => createMarkedOpfs(otherFs);

return { opfs };
})();
