// Copyright 2018-2026 the Deno authors. MIT license.

// Documentation partially adapted from [MDN](https://developer.mozilla.org/),
// by Mozilla Contributors, which is licensed under CC-BY-SA 2.5.

// deno-lint-ignore-file no-explicit-any no-var

/// <reference no-default-lib="true" />
/// <reference lib="esnext" />

/**
 * The storage manager of the program's origin, `navigator.storage`: the
 * origin private file system's root, and the storage it uses.
 *
 * The origin is the program's storage key, as for `localStorage`:
 * `--location`, else the `deno.json`, else the main module. The files live
 * in Deno's origin data folder and need no permission.
 *
 * @category Storage
 */
interface StorageManager {
  /** The root directory of the origin private file system. Rejects with a
   * `SecurityError` `DOMException` when the program has no storage key. */
  getDirectory(): Promise<FileSystemDirectoryHandle>;
  /** `usage`: the bytes the origin stores; `quota`: `usage` plus the bytes
   * free on the volume. */
  estimate(): Promise<StorageEstimate>;
  /** Always `true` in a window: the storage is never evicted. Not available
   * in workers. */
  persist(): Promise<boolean>;
  /** Always `true`: the storage is never evicted. */
  persisted(): Promise<boolean>;
}

/** @category Storage */
declare var StorageManager: typeof globalThis extends
  { document: any; StorageManager: infer T } ? T : {
  readonly prototype: StorageManager;
  new (): never;
};

/**
 * What {@linkcode StorageManager.estimate} reports, in bytes.
 *
 * @category Storage
 */
interface StorageEstimate {
  quota?: number;
  usage?: number;
}

/** @category File System */
interface FileSystemCreateWritableOptions {
  /** Start from the file's contents instead of an empty file. */
  keepExistingData?: boolean;
}

/** @category File System */
interface FileSystemGetDirectoryOptions {
  create?: boolean;
}

/** @category File System */
interface FileSystemGetFileOptions {
  create?: boolean;
}

/** @category File System */
interface FileSystemRemoveOptions {
  recursive?: boolean;
}

/**
 * A command written to a {@linkcode FileSystemWritableFileStream}.
 *
 * @category File System
 */
interface WriteParams {
  type: "seek" | "truncate" | "write";
  data?: BufferSource | Blob | string | null;
  position?: number | null;
  size?: number | null;
}

/**
 * A file or a directory of the origin private file system. A handle names
 * the entry by its path from the root.
 *
 * @category File System
 */
interface FileSystemHandle {
  readonly kind: "directory" | "file";
  readonly name: string;
  /** Whether both handles name the same entry. */
  isSameEntry(other: FileSystemHandle): Promise<boolean>;
  /** Removes the entry (a directory with its contents with
   * `recursive: true`). Rejects with `NoModificationAllowedError` while a
   * writable on the file, or on a file in the directory, is open. */
  remove(options?: FileSystemRemoveOptions): Promise<void>;
  /** Renames the entry, or moves it to another directory; the handle
   * follows it. */
  move(newName: string): Promise<void>;
  move(destination: FileSystemDirectoryHandle, newName?: string): Promise<void>;
}

/** @category File System */
declare var FileSystemHandle: typeof globalThis extends
  { document: any; FileSystemHandle: infer T } ? T : {
  readonly prototype: FileSystemHandle;
  new (): never;
};

/**
 * A file of the origin private file system.
 *
 * @category File System
 */
interface FileSystemFileHandle extends FileSystemHandle {
  readonly kind: "file";
  /** A snapshot of the file's contents, read into memory. */
  getFile(): Promise<File>;
  /** A stream whose writes go to a scratch copy of the file and replace the
   * file at once when it is closed. */
  createWritable(
    options?: FileSystemCreateWritableOptions,
  ): Promise<FileSystemWritableFileStream>;
}

/** @category File System */
declare var FileSystemFileHandle: typeof globalThis extends
  { document: any; FileSystemFileHandle: infer T } ? T : {
  readonly prototype: FileSystemFileHandle;
  new (): never;
};

/**
 * An async iterator over a directory's entries, as they were when it was
 * made.
 *
 * @category File System
 */
interface FileSystemDirectoryHandleAsyncIterator<T>
  extends AsyncIteratorObject<T, BuiltinIteratorReturn, unknown> {
  [Symbol.asyncIterator](): FileSystemDirectoryHandleAsyncIterator<T>;
}

/**
 * A directory of the origin private file system.
 *
 * @category File System
 */
interface FileSystemDirectoryHandle extends FileSystemHandle {
  readonly kind: "directory";
  getDirectoryHandle(
    name: string,
    options?: FileSystemGetDirectoryOptions,
  ): Promise<FileSystemDirectoryHandle>;
  getFileHandle(
    name: string,
    options?: FileSystemGetFileOptions,
  ): Promise<FileSystemFileHandle>;
  removeEntry(name: string, options?: FileSystemRemoveOptions): Promise<void>;
  /** The names from this directory to `possibleDescendant`, or `null` when it
   * isn't beneath this directory. */
  resolve(possibleDescendant: FileSystemHandle): Promise<string[] | null>;
  // The entries are typed as TypeScript's DOM library types them: a program that
  // also loads the DOM library merges both declarations, and these overloads,
  // checked first, must not widen what the DOM library promises.
  [Symbol.asyncIterator](): FileSystemDirectoryHandleAsyncIterator<
    [string, FileSystemDirectoryHandle | FileSystemFileHandle]
  >;
  entries(): FileSystemDirectoryHandleAsyncIterator<
    [string, FileSystemDirectoryHandle | FileSystemFileHandle]
  >;
  keys(): FileSystemDirectoryHandleAsyncIterator<string>;
  values(): FileSystemDirectoryHandleAsyncIterator<
    FileSystemDirectoryHandle | FileSystemFileHandle
  >;
}

/** @category File System */
declare var FileSystemDirectoryHandle: typeof globalThis extends
  { document: any; FileSystemDirectoryHandle: infer T } ? T : {
  readonly prototype: FileSystemDirectoryHandle;
  new (): never;
};

/**
 * The writer of {@linkcode FileSystemFileHandle.createWritable}.
 *
 * @category File System
 */
interface FileSystemWritableFileStream extends WritableStream {
  /** Writes at the cursor, or runs a command. */
  write(data: BufferSource | Blob | string | WriteParams): Promise<void>;
  /** Moves the cursor. */
  seek(position: number): Promise<void>;
  /** Shrinks the file, or grows it with zero bytes. */
  truncate(size: number): Promise<void>;
}

/** @category File System */
declare var FileSystemWritableFileStream: typeof globalThis extends
  { document: any; FileSystemWritableFileStream: infer T } ? T : {
  readonly prototype: FileSystemWritableFileStream;
  new (): never;
};
