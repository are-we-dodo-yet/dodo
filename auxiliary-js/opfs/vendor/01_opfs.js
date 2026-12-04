// Copyright 2026 the Denext authors. MIT license.

// The Origin Private File System (DENEXT.md item 591): `navigator.storage`'s
// `StorageManager` (`getDirectory`, `estimate`, `persist`, `persisted`),
// `FileSystemHandle`, `FileSystemDirectoryHandle`, `FileSystemFileHandle`
// and `FileSystemWritableFileStream` (WHATWG File System, Storage).
//
// Behaviour adapted from thalora-web-browser 671a0f6eeb
// (engines/thalora-browser-apis/src/file/file_system/: writable_stream.rs,
// errors.rs, iterators.rs), Brainwires, MIT. Its gaps are closed here: names
// are stored in a portable encoding, not raw, and the scratch files of a
// writable live in `swap/`, outside the tree.

// (vendored: the fork's reference directive removed)

export default (function () {
// The module is a factory, `createOpfs(fs, env)`, so the same code runs over
// the built-in ops (front end A: 00_frontend.js) and over the public `Deno.*`
// file APIs (front end B: a shim that vendors this file and edits its first
// line to `export default (function () {`). It keeps no state outside the
// instance it returns, imports nothing, and reaches nothing but `fs` and
// `env`.
//
// `fs` is the origin folder's files. Every path is relative to the origin
// folder, `/`-separated; the factory keeps the tree in `root/`, the scratch
// files of `createWritable()` in `swap/` and lock files in `locks/`
// (`takeLock`), and every component it
// passes is an encoded name (`encodeName` below: lowercase ASCII letters,
// digits, `-`, `_`, `.` and `%XX`). `fs` treats a symlink as absent and never
// follows one. Its members, shaped like `Deno.*`:
// - `available()`: whether the program has an origin folder (a storage
//   key); without one `getDirectory()` rejects with `SecurityError`;
// - `mkdir(path, { recursive })`, `remove(path, { recursive })`,
//   `rename(from, to)`: Promises of `undefined`;
// - `readDir(path)`: a Promise of an array of `{ name, isFile, isDirectory,
//   isSymlink }`;
// - `lstat(path)`: a Promise of `{ isFile, isDirectory, isSymlink, size,
//   mtime, ino }` (`mtime` a `Date` or `null`, `ino` a number or `null`);
// - `open(path, { read, write, create, createNew, truncate })`: a Promise
//   of a file
//   with `Deno.FsFile`'s `read(buffer)`, `write(bytes)`,
//   `seek(offset, whence)`, `truncate(length)`, `sync()`, `stat()`,
//   `tryLock(exclusive)`, `unlock()` and `close()`; `tryLock` is the OS lock
//   (flock, `LockFileEx`), which holds across workers and processes;
// - `estimate()`: a Promise of `{ usage, available }`, the bytes under the
//   origin folder and the bytes free on its volume.
// Errors are `Deno.errors`' classes, told apart by `name` (`NotFound`,
// `AlreadyExists`, `NotADirectory`, `IsADirectory`, ...). The sync forms and
// `watch` come with the sync access handle and `FileSystemObserver`.
//
// `env` is everything else: `primordials`; `webidl`; `DOMException`; `File`,
// `BlobPrototype`; `WritableStream`, `WritableStreamDefaultWriter`; `core`:
// `encode` (a string to UTF-8 bytes), `decode` (UTF-8 bytes to a string),
// `isAnyArrayBuffer`, `isDataView`; `crypto` (`randomUUID()`,
// `subtle.digest()`);
// `isWorker` (a worker's `StorageManager` has no `persist()`); `quotaCap`
// (the most `estimate()` reports as the quota, in bytes).
function createOpfs(fs, env) {
  const {
    primordials,
    webidl,
    DOMException,
    File,
    BlobPrototype,
    WritableStream,
    WritableStreamDefaultWriter,
    crypto,
    isWorker,
    quotaCap,
  } = env;
  const { encode, decode, isAnyArrayBuffer, isDataView } = env.core;
  const {
    ArrayBufferIsView,
    ArrayPrototypeJoin,
    ArrayPrototypePush,
    ArrayPrototypeSlice,
    ArrayPrototypeSort,
    AsyncGeneratorPrototype,
    DataViewPrototypeGetBuffer,
    DataViewPrototypeGetByteLength,
    DataViewPrototypeGetByteOffset,
    DateNow,
    DatePrototypeGetTime,
    MapPrototypeDelete,
    MapPrototypeForEach,
    MapPrototypeGet,
    MapPrototypeSet,
    MathMin,
    ObjectCreate,
    ObjectDefineProperty,
    ObjectGetPrototypeOf,
    ObjectPrototypeIsPrototypeOf,
    PromisePrototypeThen,
    PromiseReject,
    PromiseResolve,
    SafeMap,
    SafeSet,
    SafeWeakMap,
    SetPrototypeHas,
    String,
    StringFromCharCode,
    StringPrototypeCharCodeAt,
    StringPrototypeIncludes,
    StringPrototypeIndexOf,
    StringPrototypeSlice,
    StringPrototypeStartsWith,
    Symbol,
    SymbolAsyncIterator,
    SymbolFor,
    SymbolToStringTag,
    TypeError,
    TypeErrorPrototype,
    TypedArrayPrototypeGetBuffer,
    TypedArrayPrototypeGetByteLength,
    TypedArrayPrototypeGetByteOffset,
    TypedArrayPrototypeGetLength,
    TypedArrayPrototypeSet,
    TypedArrayPrototypeSubarray,
    Uint8Array,
    WeakMapPrototypeGet,
    WeakMapPrototypeSet,
    uncurryThis,
  } = primordials;

  const DOMExceptionPrototype = DOMException.prototype;
  const BlobPrototypeArrayBuffer = uncurryThis(BlobPrototype.arrayBuffer);
  const WriterWrite = uncurryThis(WritableStreamDefaultWriter.prototype.write);
  const WriterReleaseLock = uncurryThis(
    WritableStreamDefaultWriter.prototype.releaseLock,
  );

  const illegalConstructorKey = Symbol("illegalConstructorKey");

  // The tree and the writables' scratch files, in the origin folder.
  const ROOT = "root";
  const SWAP = "swap";
  // The lock files (see takeLock), in the origin folder.
  const LOCKS = "locks";
  const LOWER_HEX = "0123456789abcdef";
  // Bytes read at a time when copying a file into a scratch file.
  const COPY_CHUNK = 1024 * 1024;

  // --- names on disk -------------------------------------------------------
  //
  // An injective, portable encoding: the same tree means the same files on
  // Linux, on macOS (case- and normalization-insensitive) and on Windows
  // (reserved names, `\`, trailing dots). Lowercase ASCII letters, digits,
  // `-` and `_` pass through, and so does a `.` that is neither first nor
  // last; every other byte of the name's UTF-8 is `%XX` (uppercase hex):
  // uppercase letters, other Unicode, a leading or trailing `.`, `%` itself.
  // A Windows device name (`con`, `nul`, `com1`, `lpt1`, ... before the first
  // `.`) gets its first letter escaped. The result is ASCII, holds no two
  // names that differ only in case, and is at most 255 bytes: a longer
  // encoding is a `TypeError`. `lib.rs`' `is_encoded_name` refuses anything
  // else on the native side.
  const HEX = "0123456789ABCDEF";
  const MAX_NAME_BYTES = 255;
  const RESERVED_NAMES = new SafeSet([
    "con",
    "prn",
    "aux",
    "nul",
    "com0",
    "com1",
    "com2",
    "com3",
    "com4",
    "com5",
    "com6",
    "com7",
    "com8",
    "com9",
    "lpt0",
    "lpt1",
    "lpt2",
    "lpt3",
    "lpt4",
    "lpt5",
    "lpt6",
    "lpt7",
    "lpt8",
    "lpt9",
  ]);

  function escapeByte(byte) {
    return "%" + HEX[byte >> 4] + HEX[byte & 15];
  }

  function passesThrough(byte) {
    return (byte >= 0x61 && byte <= 0x7a) || (byte >= 0x30 && byte <= 0x39) ||
      byte === 0x2d || byte === 0x5f;
  }

  // The spec's "valid file name" check (not empty, not `.` or `..`, no path
  // separator), then the encoding. `name` is a USVString.
  function encodeName(name) {
    if (
      name === "" || name === "." || name === ".." ||
      StringPrototypeIncludes(name, "/") || StringPrototypeIncludes(name, "\\")
    ) {
      throw new TypeError(`Name is not allowed: '${name}'`);
    }
    const bytes = encode(name);
    const last = TypedArrayPrototypeGetLength(bytes) - 1;
    let out = "";
    for (let i = 0; i <= last; i++) {
      const byte = bytes[i];
      if (passesThrough(byte) || (byte === 0x2e && i !== 0 && i !== last)) {
        out += StringFromCharCode(byte);
      } else {
        out += escapeByte(byte);
      }
    }
    const dot = StringPrototypeIndexOf(out, ".");
    const base = dot === -1 ? out : StringPrototypeSlice(out, 0, dot);
    if (SetPrototypeHas(RESERVED_NAMES, base)) {
      out = escapeByte(StringPrototypeCharCodeAt(out, 0)) +
        StringPrototypeSlice(out, 1);
    }
    if (out.length > MAX_NAME_BYTES) {
      throw new TypeError(
        `Name is too long: '${name}' takes ${out.length} bytes on disk, the limit is ${MAX_NAME_BYTES}`,
      );
    }
    return out;
  }

  function hexValue(code) {
    if (code >= 0x30 && code <= 0x39) return code - 0x30;
    if (code >= 0x41 && code <= 0x46) return code - 0x37;
    return -1;
  }

  // The name an encoded name stands for, or `null` when it isn't the
  // canonical encoding of any (a file put there by something else).
  function decodeName(encoded) {
    const bytes = new Uint8Array(encoded.length);
    let length = 0;
    for (let i = 0; i < encoded.length; i++) {
      const code = StringPrototypeCharCodeAt(encoded, i);
      if (code === 0x25) {
        const high = hexValue(StringPrototypeCharCodeAt(encoded, i + 1));
        const low = hexValue(StringPrototypeCharCodeAt(encoded, i + 2));
        if (high === -1 || low === -1) return null;
        bytes[length++] = high * 16 + low;
        i += 2;
      } else if (code < 0x80) {
        bytes[length++] = code;
      } else {
        return null;
      }
    }
    const name = decode(TypedArrayPrototypeSubarray(bytes, 0, length));
    try {
      if (encodeName(name) !== encoded) return null;
    } catch {
      return null;
    }
    return name;
  }

  function pathOf(encoded) {
    return encoded.length === 0
      ? ROOT
      : ROOT + "/" + ArrayPrototypeJoin(encoded, "/");
  }

  function isPrefix(prefix, list) {
    if (prefix.length > list.length) return false;
    for (let i = 0; i < prefix.length; i++) {
      if (prefix[i] !== list[i]) return false;
    }
    return true;
  }

  function appended(list, item) {
    const out = ArrayPrototypeSlice(list);
    ArrayPrototypePush(out, item);
    return out;
  }

  // --- errors ----------------------------------------------------------------

  function isAbsent(err) {
    const name = err?.name;
    return name === "NotFound" || name === "NotADirectory" ||
      name === "FilesystemLoop";
  }

  // A file system error as the DOMException the spec names for it (the
  // table of thalora's errors.rs, on Deno's error classes).
  function fsError(err, what) {
    if (
      ObjectPrototypeIsPrototypeOf(DOMExceptionPrototype, err) ||
      ObjectPrototypeIsPrototypeOf(TypeErrorPrototype, err)
    ) {
      return err;
    }
    const detail = err?.message ?? String(err);
    if (isAbsent(err)) {
      return new DOMException(
        `${what}: the entry was not found`,
        "NotFoundError",
      );
    }
    switch (err?.name) {
      case "IsADirectory":
        return new DOMException(`${what}: ${detail}`, "TypeMismatchError");
      case "AlreadyExists":
        return new DOMException(
          `${what}: ${detail}`,
          "InvalidModificationError",
        );
      // a refused Deno permission (only a front end over the public Deno.*
      // APIs can meet one) is the spec's permission refusal, never a lock
      // conflict
      case "NotCapable":
        return new DOMException(`${what}: ${detail}`, "NotAllowedError");
      case "PermissionDenied":
      case "Busy":
        return new DOMException(
          `${what}: ${detail}`,
          "NoModificationAllowedError",
        );
    }
    if (err?.code === "ENOSPC") {
      return new DOMException(`${what}: ${detail}`, "QuotaExceededError");
    }
    return new DOMException(`${what}: ${detail}`, "InvalidStateError");
  }

  // A promise-returning operation's result: its exceptions as rejections.
  function promiseOf(operation) {
    try {
      return PromiseResolve(operation());
    } catch (err) {
      return PromiseReject(err);
    }
  }

  async function guard(what, operation) {
    try {
      return await operation();
    } catch (err) {
      throw fsError(err, what);
    }
  }

  function notFound(what) {
    return new DOMException(
      `${what}: the entry was not found`,
      "NotFoundError",
    );
  }

  function typeMismatch(what, kind) {
    return new DOMException(
      `${what}: the entry is not a ${kind}`,
      "TypeMismatchError",
    );
  }

  // The entry at `path`: "file", "directory", or `null` when there is none
  // (or only a symlink, or a missing folder on the way).
  async function kindAt(path, what) {
    let stat;
    try {
      stat = await fs.lstat(path);
    } catch (err) {
      if (isAbsent(err)) return null;
      throw fsError(err, what);
    }
    if (stat.isSymlink) return null;
    if (stat.isDirectory) return "directory";
    return stat.isFile ? "file" : null;
  }

  // --- locks -------------------------------------------------------------------

  function closeQuietly(file) {
    try {
      file.close();
    } catch {
      // already closed
    }
  }

  async function releaseFile(file) {
    try {
      await file.unlock();
    } catch {
      // not locked
    }
    closeQuietly(file);
  }

  // Locks are OS locks (a file's `tryLock`: flock, `LockFileEx`), so they
  // hold across workers and processes of the origin with no shared state.
  // They are taken on a lock file per entry path in `locks/` (named by the
  // SHA-256 of the encoded path), not on the entry's own file: a writable's
  // commit replaces the file with a new one, which a lock on the old one
  // wouldn't cover, and Windows' byte-range locks are mandatory, so a lock
  // on the file would block its readers. Exclusive for a sync access handle
  // and an "exclusive" writable, shared for a "siloed" writable (the
  // default), and exclusive on every file of an entry while it is removed or
  // moved. A conflict rejects with NoModificationAllowedError at once;
  // nothing waits.
  async function lockFileOf(path) {
    const digest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", encode(path)),
    );
    let name = "";
    for (let i = 0; i < TypedArrayPrototypeGetLength(digest); i++) {
      name += LOWER_HEX[digest[i] >> 4] + LOWER_HEX[digest[i] & 15];
    }
    return LOCKS + "/" + name;
  }

  function lockConflict(what) {
    return new DOMException(
      `${what}: the file is locked (an open writable or access handle)`,
      "NoModificationAllowedError",
    );
  }

  // Whether `file` is still the lock file at `lockPath`: one is removed with
  // its entry (`drop()`), so one opened just before may be gone once locked.
  // Only its absence means "not current"; any other error is thrown as it
  // is, never reported as a lock conflict.
  async function isCurrent(file, lockPath, what) {
    const opened = await guard(what, () => file.stat());
    let named;
    try {
      named = await fs.lstat(lockPath);
    } catch (err) {
      if (isAbsent(err)) return false;
      throw fsError(err, what);
    }
    if (
      opened.ino === null || opened.ino === undefined || named.ino === null ||
      named.ino === undefined
    ) {
      return true;
    }
    return opened.ino === named.ino;
  }

  async function takeLock(path, exclusive, what) {
    const lockPath = await lockFileOf(path);
    await guard(what, () => fs.mkdir(LOCKS, { recursive: true }));
    for (let attempt = 0; attempt < 8; attempt++) {
      const file = await guard(
        what,
        () => fs.open(lockPath, { read: true, write: true, create: true }),
      );
      let locked;
      try {
        locked = await file.tryLock(exclusive);
      } catch (err) {
        closeQuietly(file);
        throw fsError(err, what);
      }
      if (!locked) {
        closeQuietly(file);
        throw lockConflict(what);
      }
      let current;
      try {
        current = await isCurrent(file, lockPath, what);
      } catch (err) {
        await releaseFile(file);
        throw err;
      }
      if (current) {
        let released = false;
        return {
          __proto__: null,
          async release() {
            if (released) return;
            released = true;
            await releaseFile(file);
          },
          // The entry is gone: its lock file goes too, then the lock.
          async drop() {
            if (released) return;
            try {
              await fs.remove(lockPath, { recursive: false });
            } catch {
              // removed meanwhile
            }
            released = true;
            await releaseFile(file);
          },
        };
      }
      await releaseFile(file);
    }
    // the lock file was replaced under us every time
    throw new DOMException(
      `${what}: the lock file of the entry keeps being replaced`,
      "InvalidStateError",
    );
  }

  // The locks this realm holds or is taking, by encoded path. A call that
  // takes locks (createWritable(), remove(), removeEntry(), move()) enters
  // its own here synchronously, when it is made, before any I/O, so a
  // conflicting call made while it is in flight fails at once with
  // NoModificationAllowedError (an ongoing move or remove holds its entry's
  // lock), and two calls made in a row are decided in that order. The OS
  // locks (`takeLock`) then cover the other workers and processes. A lock on
  // a path also covers what is beneath it: an exclusive one conflicts with
  // any lock on the same path, an ancestor or a descendant (removing or
  // moving a directory with an open writable in it), a shared one only with
  // an exclusive one there.
  const heldLocks = new SafeMap();

  function relatedPaths(a, b) {
    return a === b || StringPrototypeStartsWith(b, a + "/") ||
      StringPrototypeStartsWith(a, b + "/");
  }

  function holdLock(path, exclusive, what) {
    MapPrototypeForEach(heldLocks, (state, held) => {
      if (relatedPaths(held, path) && (exclusive || state.exclusive)) {
        throw lockConflict(what);
      }
    });
    let state = MapPrototypeGet(heldLocks, path);
    if (state === undefined) {
      state = { __proto__: null, count: 0, exclusive: false };
      MapPrototypeSet(heldLocks, path, state);
    }
    state.count++;
    if (exclusive) state.exclusive = true;
    let released = false;
    return {
      __proto__: null,
      release() {
        if (released) return;
        released = true;
        state.count--;
        if (exclusive) state.exclusive = false;
        if (state.count === 0) MapPrototypeDelete(heldLocks, path);
      },
    };
  }

  async function releaseAll(locks) {
    for (let i = 0; i < locks.length; i++) await locks[i].release();
  }

  async function dropAll(locks) {
    for (let i = 0; i < locks.length; i++) await locks[i].drop();
  }

  // Exclusive locks on every file of the entry at `path` (the file, or all
  // beneath the directory), added to `locks`; on a conflict, none.
  async function lockEntry(path, kind, what, locks) {
    const taken = [];
    try {
      await collectLocks(path, kind, what, taken);
    } catch (err) {
      await releaseAll(taken);
      throw err;
    }
    for (let i = 0; i < taken.length; i++) ArrayPrototypePush(locks, taken[i]);
  }

  async function collectLocks(path, kind, what, taken) {
    if (kind === "file") {
      ArrayPrototypePush(taken, await takeLock(path, true, what));
      return;
    }
    const entries = await guard(what, () => fs.readDir(path));
    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i];
      if (entry.isSymlink || decodeName(entry.name) === null) continue;
      if (entry.isDirectory) {
        await collectLocks(path + "/" + entry.name, "directory", what, taken);
      } else if (entry.isFile) {
        await collectLocks(path + "/" + entry.name, "file", what, taken);
      }
    }
  }

  // --- entries -----------------------------------------------------------------

  // Runs `operation` while `held` (from `holdLock`) is held.
  async function whileHeld(held, operation) {
    try {
      return await operation();
    } finally {
      held.release();
    }
  }

  // Removes the entry at `path` (the `removeEntry()` and `remove()` steps).
  // `expectedKind` is the handle's kind, or `null` for `removeEntry()`. Its
  // lock is entered when this is called; a lock is checked before whether a
  // directory is empty, as the spec orders them.
  function removeAt(path, expectedKind, recursive, what) {
    const held = holdLock(path, true, what);
    return whileHeld(held, async () => {
      const kind = await kindAt(path, what);
      if (kind === null || (expectedKind !== null && kind !== expectedKind)) {
        throw notFound(what);
      }
      const locks = [];
      await lockEntry(path, kind, what, locks);
      try {
        if (kind === "directory" && !recursive) {
          const entries = await guard(what, () => fs.readDir(path));
          if (entries.length !== 0) {
            throw new DOMException(
              `${what}: the directory is not empty`,
              "InvalidModificationError",
            );
          }
        }
        await guard(
          what,
          () =>
            fs.remove(path, { recursive: kind === "directory" && recursive }),
        );
      } catch (err) {
        await releaseAll(locks);
        throw err;
      }
      await dropAll(locks);
    });
  }

  // Removing the root removes everything in it; the root stays.
  function clearRoot(what) {
    const held = holdLock(ROOT, true, what);
    return whileHeld(held, () => clearRootLocked(what));
  }

  async function clearRootLocked(what) {
    const entries = await guard(what, () => fs.readDir(ROOT));
    const locks = [];
    await lockEntry(ROOT, "directory", what, locks);
    try {
      for (let i = 0; i < entries.length; i++) {
        const entry = entries[i];
        if (entry.isSymlink || decodeName(entry.name) === null) continue;
        await guard(
          what,
          () =>
            fs.remove(ROOT + "/" + entry.name, {
              recursive: entry.isDirectory,
            }),
        );
      }
    } catch (err) {
      await releaseAll(locks);
      throw err;
    }
    await dropAll(locks);
  }

  // The entries of the folder at `encoded`, read once: the snapshot an
  // iterator walks (thalora's iterators.rs; Chrome's behaviour). Symlinks,
  // other kinds and names that aren't canonical encodings are left out.
  async function listChildren(encoded, what) {
    const raw = await guard(what, () => fs.readDir(pathOf(encoded)));
    const out = [];
    for (let i = 0; i < raw.length; i++) {
      const entry = raw[i];
      if (entry.isSymlink) continue;
      const kind = entry.isDirectory
        ? "directory"
        : entry.isFile
        ? "file"
        : null;
      if (kind === null) continue;
      const name = decodeName(entry.name);
      if (name === null) continue;
      ArrayPrototypePush(out, {
        __proto__: null,
        name,
        encodedName: entry.name,
        kind,
      });
    }
    ArrayPrototypeSort(
      out,
      (a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
    );
    return out;
  }

  // Scratch files nobody holds any more (a process that ended with a
  // writable open): each writable holds an exclusive lock on its own.
  async function sweepSwap() {
    let entries;
    try {
      entries = await fs.readDir(SWAP);
    } catch {
      return;
    }
    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i];
      if (!entry.isFile || decodeName(entry.name) === null) continue;
      const path = SWAP + "/" + entry.name;
      let file;
      try {
        file = await fs.open(path, { read: true });
      } catch {
        continue;
      }
      let free = false;
      try {
        free = await file.tryLock(true);
      } catch {
        // leave it
      }
      await releaseFile(file);
      if (free) {
        try {
          await fs.remove(path, { recursive: false });
        } catch {
          // removed meanwhile
        }
      }
    }
  }

  // --- conversions -------------------------------------------------------------

  const convertGetFileOptions = webidl.createDictionaryConverter(
    "FileSystemGetFileOptions",
    [{
      key: "create",
      converter: webidl.converters.boolean,
      defaultValue: false,
    }],
  );
  const convertGetDirectoryOptions = webidl.createDictionaryConverter(
    "FileSystemGetDirectoryOptions",
    [{
      key: "create",
      converter: webidl.converters.boolean,
      defaultValue: false,
    }],
  );
  const convertRemoveOptions = webidl.createDictionaryConverter(
    "FileSystemRemoveOptions",
    [{
      key: "recursive",
      converter: webidl.converters.boolean,
      defaultValue: false,
    }],
  );
  const convertCreateWritableOptions = webidl.createDictionaryConverter(
    "FileSystemCreateWritableOptions",
    [
      {
        key: "keepExistingData",
        converter: webidl.converters.boolean,
        defaultValue: false,
      },
      {
        // tentative (WPT's lock-mode tests): "exclusive" takes an exclusive
        // lock instead of the shared one
        key: "mode",
        converter: webidl.createEnumConverter(
          "FileSystemWritableFileStreamMode",
          ["exclusive", "siloed"],
        ),
        defaultValue: "siloed",
      },
    ],
  );
  const convertNullableSize = webidl.createNullableConverter(
    webidl.converters["unsigned long long"],
  );
  const convertWriteParams = webidl.createDictionaryConverter("WriteParams", [
    {
      key: "type",
      converter: webidl.createEnumConverter("WriteCommandType", [
        "write",
        "seek",
        "truncate",
      ]),
      required: true,
    },
    { key: "size", converter: convertNullableSize },
    { key: "position", converter: convertNullableSize },
    { key: "data", converter: webidl.converters.any },
  ]);

  function bytesOf(source) {
    if (isAnyArrayBuffer(source)) return new Uint8Array(source);
    if (isDataView(source)) {
      return new Uint8Array(
        DataViewPrototypeGetBuffer(source),
        DataViewPrototypeGetByteOffset(source),
        DataViewPrototypeGetByteLength(source),
      );
    }
    return new Uint8Array(
      TypedArrayPrototypeGetBuffer(source),
      TypedArrayPrototypeGetByteOffset(source),
      TypedArrayPrototypeGetByteLength(source),
    );
  }

  function isObject(value) {
    return (typeof value === "object" && value !== null) ||
      typeof value === "function";
  }

  // `(BufferSource or Blob or USVString)` as bytes.
  async function dataBytes(data, prefix, context) {
    if (isObject(data)) {
      if (ObjectPrototypeIsPrototypeOf(BlobPrototype, data)) {
        return new Uint8Array(await BlobPrototypeArrayBuffer(data));
      }
      if (isAnyArrayBuffer(data) || ArrayBufferIsView(data)) {
        return bytesOf(data);
      }
    }
    return encode(webidl.converters.USVString(data, prefix, context));
  }

  // A chunk written to a writable, as one command: `{ type: "write", data,
  // position }`, `{ type: "seek", position }` or `{ type: "truncate", size }`
  // (`FileSystemWriteChunkType`; a missing member is a SyntaxError, as WPT
  // expects).
  async function convertChunk(chunk) {
    const prefix = "Failed to write to 'FileSystemWritableFileStream'";
    const context = "Argument 1";
    if (isObject(chunk)) {
      if (
        ObjectPrototypeIsPrototypeOf(BlobPrototype, chunk) ||
        isAnyArrayBuffer(chunk) || ArrayBufferIsView(chunk)
      ) {
        return {
          __proto__: null,
          type: "write",
          data: await dataBytes(chunk, prefix, context),
          position: null,
        };
      }
    } else if (chunk !== undefined && chunk !== null) {
      return {
        __proto__: null,
        type: "write",
        data: await dataBytes(chunk, prefix, context),
        position: null,
      };
    }
    const params = convertWriteParams(chunk, prefix, context);
    switch (params.type) {
      case "write": {
        if (params.data === undefined) {
          throw new DOMException(
            `${prefix}: a 'write' command needs 'data'`,
            "SyntaxError",
          );
        }
        if (params.data === null) {
          throw new TypeError(`${prefix}: 'data' is null`);
        }
        return {
          __proto__: null,
          type: "write",
          data: await dataBytes(params.data, prefix, "'data'"),
          position: params.position ?? null,
        };
      }
      case "seek":
        if (params.position === undefined || params.position === null) {
          throw new DOMException(
            `${prefix}: a 'seek' command needs 'position'`,
            "SyntaxError",
          );
        }
        return { __proto__: null, type: "seek", position: params.position };
      default:
        if (params.size === undefined || params.size === null) {
          throw new DOMException(
            `${prefix}: a 'truncate' command needs 'size'`,
            "SyntaxError",
          );
        }
        return { __proto__: null, type: "truncate", size: params.size };
    }
  }

  // --- writable file streams ---------------------------------------------------

  async function writeAll(file, bytes) {
    const length = TypedArrayPrototypeGetByteLength(bytes);
    let offset = 0;
    while (offset < length) {
      const written = await file.write(
        TypedArrayPrototypeSubarray(bytes, offset),
      );
      if (!(written > 0)) {
        throw new DOMException("The write wrote nothing", "InvalidStateError");
      }
      offset += written;
    }
  }

  // Reads the whole of `file` (`sizeHint` bytes expected).
  async function readAll(file, sizeHint) {
    let buffer = new Uint8Array(sizeHint + 1);
    let length = 0;
    while (true) {
      if (length === TypedArrayPrototypeGetLength(buffer)) {
        const bigger = new Uint8Array(length * 2);
        TypedArrayPrototypeSet(bigger, buffer);
        buffer = bigger;
      }
      const read = await file.read(TypedArrayPrototypeSubarray(buffer, length));
      if (read === null) break;
      length += read;
    }
    return TypedArrayPrototypeSubarray(buffer, 0, length);
  }

  // A new scratch file in `swap/`, holding the target's contents when
  // `keepExistingData`. It is created and locked (exclusive) before any data
  // goes in, so `sweepSwap` never takes a live one.
  async function openSwap(target, keepExistingData, what) {
    await guard(what, () => fs.mkdir(SWAP, { recursive: true }));
    const path = SWAP + "/" + crypto.randomUUID();
    const file = await guard(
      what,
      () => fs.open(path, { read: true, write: true, createNew: true }),
    );
    try {
      await file.tryLock(true);
      if (keepExistingData) {
        const source = await fs.open(target, { read: true });
        try {
          const chunk = new Uint8Array(COPY_CHUNK);
          while (true) {
            const read = await source.read(chunk);
            if (read === null) break;
            await writeAll(file, TypedArrayPrototypeSubarray(chunk, 0, read));
          }
        } finally {
          closeQuietly(source);
        }
      }
    } catch (err) {
      await releaseFile(file);
      try {
        await fs.remove(path, { recursive: false });
      } catch {
        // the sweep removes it
      }
      throw fsError(err, what);
    }
    return { __proto__: null, path, file, cursor: 0, done: false };
  }

  // The underlying sink of a writable: the writes go to the scratch file;
  // `close()` renames it over the target (an atomic commit) and `abort()`,
  // or a failed write, removes it. The target's lock is held until then.
  function createSink(target, lock, swap) {
    const what = "FileSystemWritableFileStream";
    async function discard() {
      if (swap.done) return;
      swap.done = true;
      await releaseFile(swap.file);
      try {
        await fs.remove(swap.path, { recursive: false });
      } catch {
        // the sweep removes it
      }
      await lock.release();
    }
    async function write(chunk) {
      try {
        const command = await convertChunk(chunk);
        const file = swap.file;
        switch (command.type) {
          case "write":
            if (command.position !== null) swap.cursor = command.position;
            await guard(what, () => file.seek(swap.cursor, 0));
            await guard(what, () => writeAll(file, command.data));
            swap.cursor += TypedArrayPrototypeGetByteLength(command.data);
            break;
          case "seek":
            swap.cursor = command.position;
            break;
          default:
            await guard(what, () => file.truncate(command.size));
            if (swap.cursor > command.size) swap.cursor = command.size;
        }
      } catch (err) {
        await discard();
        throw err;
      }
    }
    async function close() {
      swap.done = true;
      let error = null;
      try {
        await swap.file.sync();
      } catch (err) {
        error = err;
      }
      await releaseFile(swap.file);
      if (error === null) {
        try {
          await fs.rename(swap.path, target);
        } catch (err) {
          error = err;
        }
      }
      if (error !== null) {
        try {
          await fs.remove(swap.path, { recursive: false });
        } catch {
          // the sweep removes it
        }
      }
      await lock.release();
      if (error !== null) throw fsError(error, what);
    }
    return { __proto__: null, write, close, abort: discard };
  }

  function writeThrough(stream, chunk) {
    let writer;
    try {
      writer = new WritableStreamDefaultWriter(stream);
    } catch (err) {
      return PromiseReject(err);
    }
    const promise = WriterWrite(writer, chunk);
    WriterReleaseLock(writer);
    return promise;
  }

  let isWritable;

  class FileSystemWritableFileStream extends WritableStream {
    #brand = true;
    #mode;

    constructor(key = undefined, sink = undefined, mode = undefined) {
      if (key !== illegalConstructorKey) {
        webidl.illegalConstructor();
      }
      super(sink);
      this.#mode = mode;
    }

    // tentative (WPT's lock-mode tests): the lock it holds
    get mode() {
      assertWritable(this);
      return this.#mode;
    }

    static {
      isWritable = (value) => isObject(value) && #brand in value;
    }

    write(data) {
      const prefix =
        "Failed to execute 'write' on 'FileSystemWritableFileStream'";
      try {
        assertWritable(this);
        webidl.requiredArguments(arguments.length, 1, prefix);
      } catch (err) {
        return PromiseReject(err);
      }
      return writeThrough(this, data);
    }

    seek(position) {
      const prefix =
        "Failed to execute 'seek' on 'FileSystemWritableFileStream'";
      try {
        assertWritable(this);
        webidl.requiredArguments(arguments.length, 1, prefix);
        position = webidl.converters["unsigned long long"](
          position,
          prefix,
          "Argument 1",
        );
      } catch (err) {
        return PromiseReject(err);
      }
      return writeThrough(this, { __proto__: null, type: "seek", position });
    }

    truncate(size) {
      const prefix =
        "Failed to execute 'truncate' on 'FileSystemWritableFileStream'";
      try {
        assertWritable(this);
        webidl.requiredArguments(arguments.length, 1, prefix);
        size = webidl.converters["unsigned long long"](
          size,
          prefix,
          "Argument 1",
        );
      } catch (err) {
        return PromiseReject(err);
      }
      return writeThrough(this, { __proto__: null, type: "truncate", size });
    }
  }
  webidl.configureInterface(FileSystemWritableFileStream);
  const FileSystemWritableFileStreamPrototype =
    FileSystemWritableFileStream.prototype;

  function assertWritable(self) {
    if (
      !isWritable(self) ||
      !ObjectPrototypeIsPrototypeOf(FileSystemWritableFileStreamPrototype, self)
    ) {
      throw new TypeError("Illegal invocation");
    }
  }

  // --- handles -----------------------------------------------------------------

  // A handle is a locator: its kind and its path from the root, as names
  // and as their encodings (the root's are empty). `move()` changes it.
  let handleKind;
  let handleNames;
  let handleEncoded;
  let isHandle;

  class FileSystemHandle {
    #kind;
    #names;
    #encoded;

    constructor(
      key = undefined,
      kind = undefined,
      names = undefined,
      encoded = undefined,
    ) {
      if (key !== illegalConstructorKey) {
        webidl.illegalConstructor();
      }
      this.#kind = kind;
      this.#names = names;
      this.#encoded = encoded;
    }

    static {
      handleKind = (handle) => handle.#kind;
      handleNames = (handle) => handle.#names;
      handleEncoded = (handle) => handle.#encoded;
      isHandle = (value) => isObject(value) && #kind in value;
    }

    get kind() {
      assertHandle(this, FileSystemHandlePrototype);
      return this.#kind;
    }

    get name() {
      assertHandle(this, FileSystemHandlePrototype);
      return nameOf(this);
    }

    isSameEntry(other) {
      const length = arguments.length;
      return promiseOf(() => {
        assertHandle(this, FileSystemHandlePrototype);
        const prefix = "Failed to execute 'isSameEntry' on 'FileSystemHandle'";
        webidl.requiredArguments(length, 1, prefix);
        other = convertHandle(other, prefix, "Argument 1");
        if (handleKind(other) !== this.#kind) return false;
        const mine = this.#encoded;
        const theirs = handleEncoded(other);
        return mine.length === theirs.length && isPrefix(mine, theirs);
      });
    }

    // Chrome's `remove()` (WPT FileSystemBaseHandle-remove): the entry's
    // removal, the root's contents for the root.
    async remove(options = undefined) {
      assertHandle(this, FileSystemHandlePrototype);
      const prefix = "Failed to execute 'remove' on 'FileSystemHandle'";
      options = convertRemoveOptions(options, prefix, "Argument 1");
      const what = "remove()";
      const encoded = this.#encoded;
      const kind = this.#kind;
      await (encoded.length === 0
        ? clearRoot(what)
        : removeAt(pathOf(encoded), kind, options.recursive, what));
    }

    // Chrome's `move()` (WPT FileSystemFileHandle-move): `move(name)`,
    // `move(directory)` and `move(directory, name)`. The handle follows the
    // entry. Refused while the entry, or the file it would replace, is
    // locked.
    async move(destinationOrName = undefined, newName = undefined) {
      assertHandle(this, FileSystemHandlePrototype);
      const prefix = "Failed to execute 'move' on 'FileSystemHandle'";
      webidl.requiredArguments(arguments.length, 1, prefix);
      const what = "move()";
      let destNames;
      let destEncoded;
      let name;
      if (
        isHandle(destinationOrName) &&
        ObjectPrototypeIsPrototypeOf(
          FileSystemDirectoryHandlePrototype,
          destinationOrName,
        )
      ) {
        destNames = handleNames(destinationOrName);
        destEncoded = handleEncoded(destinationOrName);
        name = arguments.length >= 2
          ? webidl.converters.USVString(newName, prefix, "Argument 2")
          : nameOf(this);
      } else if (arguments.length >= 2) {
        throw new TypeError(
          `${prefix}: Argument 1 is not a FileSystemDirectoryHandle`,
        );
      } else {
        name = webidl.converters.USVString(
          destinationOrName,
          prefix,
          "Argument 1",
        );
        destNames = ArrayPrototypeSlice(this.#names, 0, -1);
        destEncoded = ArrayPrototypeSlice(this.#encoded, 0, -1);
      }
      const encodedName = encodeName(name);
      const fromEncoded = this.#encoded;
      if (fromEncoded.length === 0) {
        throw new DOMException(
          `${what}: the root can't be moved`,
          "InvalidModificationError",
        );
      }
      const toEncoded = appended(destEncoded, encodedName);
      const from = pathOf(fromEncoded);
      const to = pathOf(toEncoded);
      // the entry and its destination, entered now (see holdLock); a
      // destination beneath the entry, or above it, is covered by the
      // entry's own
      const heldFrom = holdLock(from, true, what);
      let heldTo = null;
      try {
        if (!relatedPaths(from, to)) heldTo = holdLock(to, true, what);
      } catch (err) {
        heldFrom.release();
        throw err;
      }
      try {
        const kind = await kindAt(from, what);
        if (kind !== this.#kind) throw notFound(what);
        if (from === to) return;
        if (kind === "directory" && isPrefix(fromEncoded, toEncoded)) {
          throw new DOMException(
            `${what}: a directory can't be moved into itself`,
            "InvalidModificationError",
          );
        }
        if ((await kindAt(pathOf(destEncoded), what)) !== "directory") {
          throw notFound(what);
        }
        const existing = await kindAt(to, what);
        if (existing !== null) {
          if (kind === "directory" || existing === "directory") {
            throw new DOMException(
              `${what}: an entry already exists at the destination`,
              "InvalidModificationError",
            );
          }
        }
        // the file it replaces, and every file it moves
        const toLocks = [];
        const fromLocks = [];
        if (existing !== null) await lockEntry(to, existing, what, toLocks);
        try {
          await lockEntry(from, kind, what, fromLocks);
          await guard(what, () => fs.rename(from, to));
        } catch (err) {
          await releaseAll(fromLocks);
          await releaseAll(toLocks);
          throw err;
        }
        // the old paths' lock files go; the destination's stays
        await dropAll(fromLocks);
        await releaseAll(toLocks);
        this.#names = appended(destNames, name);
        this.#encoded = toEncoded;
      } finally {
        heldTo?.release();
        heldFrom.release();
      }
    }

    [SymbolFor("Deno.privateCustomInspect")](inspect, inspectOptions) {
      if (!isHandle(this)) {
        return "FileSystemHandle {}";
      }
      const type = this.#kind === "file"
        ? "FileSystemFileHandle"
        : "FileSystemDirectoryHandle";
      return `${type} ${
        inspect({ kind: this.#kind, name: nameOf(this) }, inspectOptions)
      }`;
    }
  }
  webidl.configureInterface(FileSystemHandle);
  const FileSystemHandlePrototype = FileSystemHandle.prototype;

  function nameOf(handle) {
    const names = handleNames(handle);
    return names.length === 0 ? "" : names[names.length - 1];
  }

  function assertHandle(self, prototype) {
    if (!isHandle(self) || !ObjectPrototypeIsPrototypeOf(prototype, self)) {
      throw new TypeError("Illegal invocation");
    }
  }

  function convertHandle(value, prefix, context) {
    if (!isHandle(value)) {
      throw new TypeError(`${prefix}: ${context} is not a FileSystemHandle`);
    }
    return value;
  }

  class FileSystemFileHandle extends FileSystemHandle {
    constructor(key = undefined, names = undefined, encoded = undefined) {
      super(key, "file", names, encoded);
    }

    // A snapshot of the file, read into memory, with its modification time.
    async getFile() {
      assertHandle(this, FileSystemFileHandlePrototype);
      const what = "getFile()";
      const path = pathOf(handleEncoded(this));
      const kind = await kindAt(path, what);
      if (kind === null) throw notFound(what);
      if (kind !== "file") throw typeMismatch(what, "file");
      const file = await guard(what, () => fs.open(path, { read: true }));
      try {
        const stat = await guard(what, () => file.stat());
        const bytes = await guard(what, () => readAll(file, stat.size));
        const lastModified = stat.mtime
          ? DatePrototypeGetTime(stat.mtime)
          : DateNow();
        return new File([bytes], nameOf(this), { lastModified });
      } finally {
        closeQuietly(file);
      }
    }

    async createWritable(options = undefined) {
      assertHandle(this, FileSystemFileHandlePrototype);
      const prefix =
        "Failed to execute 'createWritable' on 'FileSystemFileHandle'";
      options = convertCreateWritableOptions(options, prefix, "Argument 1");
      const what = "createWritable()";
      const path = pathOf(handleEncoded(this));
      const exclusive = options.mode === "exclusive";
      // entered now (see holdLock); released when the stream is done
      const held = holdLock(path, exclusive, what);
      try {
        const kind = await kindAt(path, what);
        if (kind === null) throw notFound(what);
        if (kind !== "file") throw typeMismatch(what, "file");
        const osLock = await takeLock(path, exclusive, what);
        let swap;
        try {
          swap = await openSwap(path, options.keepExistingData, what);
        } catch (err) {
          await osLock.release();
          throw err;
        }
        const lock = {
          __proto__: null,
          async release() {
            await osLock.release();
            held.release();
          },
        };
        return new FileSystemWritableFileStream(
          illegalConstructorKey,
          createSink(path, lock, swap),
          options.mode,
        );
      } catch (err) {
        held.release();
        throw err;
      }
    }
  }
  webidl.configureInterface(FileSystemFileHandle);
  const FileSystemFileHandlePrototype = FileSystemFileHandle.prototype;

  // --- directory iteration -------------------------------------------------------

  const AsyncIteratorPrototype = ObjectGetPrototypeOf(AsyncGeneratorPrototype);
  const iterators = new SafeWeakMap();
  const DirectoryIteratorPrototype = ObjectCreate(AsyncIteratorPrototype);

  async function iteratorNextSteps(state) {
    if (state.done) return { value: undefined, done: true };
    let entries;
    try {
      entries = await state.snapshot;
    } catch (err) {
      state.done = true;
      throw err;
    }
    if (state.index >= entries.length) {
      state.done = true;
      return { value: undefined, done: true };
    }
    const entry = entries[state.index++];
    if (state.kind === "key") return { value: entry.name, done: false };
    const names = appended(state.names, entry.name);
    const encoded = appended(state.encoded, entry.encodedName);
    const handle = entry.kind === "file"
      ? new FileSystemFileHandle(illegalConstructorKey, names, encoded)
      : new FileSystemDirectoryHandle(illegalConstructorKey, names, encoded);
    if (state.kind === "value") return { value: handle, done: false };
    return { value: [entry.name, handle], done: false };
  }

  ObjectDefineProperty(DirectoryIteratorPrototype, "next", {
    __proto__: null,
    value: function next() {
      const state = isObject(this)
        ? WeakMapPrototypeGet(iterators, this)
        : undefined;
      if (state === undefined) {
        return PromiseReject(new TypeError("Illegal invocation"));
      }
      const steps = () => iteratorNextSteps(state);
      const promise = state.ongoing === undefined
        ? steps()
        : PromisePrototypeThen(state.ongoing, steps, steps);
      state.ongoing = promise;
      return promise;
    },
    writable: true,
    enumerable: true,
    configurable: true,
  });
  ObjectDefineProperty(DirectoryIteratorPrototype, SymbolToStringTag, {
    __proto__: null,
    value: "FileSystemDirectoryHandle AsyncIterator",
    writable: false,
    enumerable: false,
    configurable: true,
  });

  function createIterator(dir, kind) {
    const iterator = ObjectCreate(DirectoryIteratorPrototype);
    const encoded = handleEncoded(dir);
    const snapshot = listChildren(
      encoded,
      "FileSystemDirectoryHandle iteration",
    );
    // handled when a next() awaits it
    PromisePrototypeThen(snapshot, undefined, () => {});
    WeakMapPrototypeSet(iterators, iterator, {
      __proto__: null,
      names: handleNames(dir),
      encoded,
      kind,
      snapshot,
      index: 0,
      done: false,
      ongoing: undefined,
    });
    return iterator;
  }

  class FileSystemDirectoryHandle extends FileSystemHandle {
    constructor(key = undefined, names = undefined, encoded = undefined) {
      super(key, "directory", names, encoded);
    }

    async getFileHandle(name, options = undefined) {
      assertHandle(this, FileSystemDirectoryHandlePrototype);
      const prefix =
        "Failed to execute 'getFileHandle' on 'FileSystemDirectoryHandle'";
      webidl.requiredArguments(arguments.length, 1, prefix);
      name = webidl.converters.USVString(name, prefix, "Argument 1");
      options = convertGetFileOptions(options, prefix, "Argument 2");
      const what = "getFileHandle()";
      const encoded = appended(handleEncoded(this), encodeName(name));
      const names = appended(handleNames(this), name);
      const path = pathOf(encoded);
      let kind = await kindAt(path, what);
      if (kind === null) {
        if (!options.create) throw notFound(what);
        try {
          closeQuietly(
            await fs.open(path, { read: false, write: true, createNew: true }),
          );
          kind = "file";
        } catch (err) {
          if (err?.name !== "AlreadyExists") throw fsError(err, what);
          // made meanwhile, or a symlink is there
          kind = await kindAt(path, what);
          if (kind === null) {
            throw new DOMException(
              `${what}: the name is taken by an entry that can't be used`,
              "InvalidModificationError",
            );
          }
        }
      }
      if (kind !== "file") throw typeMismatch(what, "file");
      return new FileSystemFileHandle(illegalConstructorKey, names, encoded);
    }

    async getDirectoryHandle(name, options = undefined) {
      assertHandle(this, FileSystemDirectoryHandlePrototype);
      const prefix =
        "Failed to execute 'getDirectoryHandle' on 'FileSystemDirectoryHandle'";
      webidl.requiredArguments(arguments.length, 1, prefix);
      name = webidl.converters.USVString(name, prefix, "Argument 1");
      options = convertGetDirectoryOptions(options, prefix, "Argument 2");
      const what = "getDirectoryHandle()";
      const encoded = appended(handleEncoded(this), encodeName(name));
      const names = appended(handleNames(this), name);
      const path = pathOf(encoded);
      let kind = await kindAt(path, what);
      if (kind === null) {
        if (!options.create) throw notFound(what);
        try {
          await fs.mkdir(path, { recursive: false });
          kind = "directory";
        } catch (err) {
          if (err?.name !== "AlreadyExists") throw fsError(err, what);
          kind = await kindAt(path, what);
          if (kind === null) {
            throw new DOMException(
              `${what}: the name is taken by an entry that can't be used`,
              "InvalidModificationError",
            );
          }
        }
      }
      if (kind !== "directory") throw typeMismatch(what, "directory");
      return new FileSystemDirectoryHandle(
        illegalConstructorKey,
        names,
        encoded,
      );
    }

    async removeEntry(name, options = undefined) {
      assertHandle(this, FileSystemDirectoryHandlePrototype);
      const prefix =
        "Failed to execute 'removeEntry' on 'FileSystemDirectoryHandle'";
      webidl.requiredArguments(arguments.length, 1, prefix);
      name = webidl.converters.USVString(name, prefix, "Argument 1");
      options = convertRemoveOptions(options, prefix, "Argument 2");
      const what = "removeEntry()";
      const encoded = appended(handleEncoded(this), encodeName(name));
      await removeAt(pathOf(encoded), null, options.recursive, what);
    }

    resolve(possibleDescendant) {
      const length = arguments.length;
      return promiseOf(() => {
        assertHandle(this, FileSystemDirectoryHandlePrototype);
        const prefix =
          "Failed to execute 'resolve' on 'FileSystemDirectoryHandle'";
        webidl.requiredArguments(length, 1, prefix);
        possibleDescendant = convertHandle(
          possibleDescendant,
          prefix,
          "Argument 1",
        );
        const mine = handleEncoded(this);
        if (!isPrefix(mine, handleEncoded(possibleDescendant))) return null;
        return ArrayPrototypeSlice(
          handleNames(possibleDescendant),
          mine.length,
        );
      });
    }

    entries() {
      assertHandle(this, FileSystemDirectoryHandlePrototype);
      return createIterator(this, "key+value");
    }

    keys() {
      assertHandle(this, FileSystemDirectoryHandlePrototype);
      return createIterator(this, "key");
    }

    values() {
      assertHandle(this, FileSystemDirectoryHandlePrototype);
      return createIterator(this, "value");
    }
  }
  webidl.configureInterface(FileSystemDirectoryHandle);
  const FileSystemDirectoryHandlePrototype =
    FileSystemDirectoryHandle.prototype;
  // async_iterable<USVString, FileSystemHandle>: @@asyncIterator is entries.
  ObjectDefineProperty(
    FileSystemDirectoryHandlePrototype,
    SymbolAsyncIterator,
    {
      __proto__: null,
      value: FileSystemDirectoryHandlePrototype.entries,
      writable: true,
      enumerable: false,
      configurable: true,
    },
  );

  // --- the storage manager ---------------------------------------------------------

  let swept = false;
  let isStorageManager;

  class StorageManager {
    #brand = true;

    constructor(key = undefined) {
      if (key !== illegalConstructorKey) {
        webidl.illegalConstructor();
      }
    }

    static {
      isStorageManager = (value) => isObject(value) && #brand in value;
    }

    // The origin's root directory; `SecurityError` when the program has no
    // storage key (an opaque origin's answer).
    async getDirectory() {
      assertStorageManager(this);
      const what = "getDirectory()";
      if (!fs.available()) {
        throw new DOMException(
          `${what}: this program has no origin private file system (no storage key: run it with --location, or from a file or a deno.json)`,
          "SecurityError",
        );
      }
      await guard(what, () => fs.mkdir(ROOT, { recursive: true }));
      if (!swept) {
        swept = true;
        await sweepSwap();
      }
      return new FileSystemDirectoryHandle(illegalConstructorKey, [], []);
    }

    // `usage`: the bytes under the origin folder; `quota`: the bytes free
    // on its volume plus `usage`, at most `quotaCap`.
    async estimate() {
      assertStorageManager(this);
      if (!fs.available()) {
        throw new TypeError("estimate(): this program has no storage key");
      }
      const { usage, available } = await guard(
        "estimate()",
        () => fs.estimate(),
      );
      return { usage, quota: MathMin(usage + available, quotaCap) };
    }

    // This storage is never evicted.
    persisted() {
      return promiseOf(() => {
        assertStorageManager(this);
        if (!fs.available()) {
          throw new TypeError("persisted(): this program has no storage key");
        }
        return true;
      });
    }
  }
  if (!isWorker) {
    // [Exposed=Window]
    ObjectDefineProperty(StorageManager.prototype, "persist", {
      __proto__: null,
      value: function persist() {
        return promiseOf(() => {
          assertStorageManager(this);
          if (!fs.available()) {
            throw new TypeError("persist(): this program has no storage key");
          }
          return true;
        });
      },
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }
  webidl.configureInterface(StorageManager);
  const StorageManagerPrototype = StorageManager.prototype;

  function assertStorageManager(self) {
    if (
      !isStorageManager(self) ||
      !ObjectPrototypeIsPrototypeOf(StorageManagerPrototype, self)
    ) {
      throw new TypeError("Illegal invocation");
    }
  }

  const storage = new StorageManager(illegalConstructorKey);

  return {
    storage,
    StorageManager,
    FileSystemHandle,
    FileSystemFileHandle,
    FileSystemDirectoryHandle,
    FileSystemWritableFileStream,
    // for tests: the name encoding
    encodeName,
    decodeName,
  };
}

return { createOpfs };
})();
