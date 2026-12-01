// Copyright 2026 Brainwires. MIT license.

// Front end B's `fs`: the origin folder's files over the public `Deno.*`
// file APIs, in the shape the factory's header comment (vendor/01_opfs.js)
// describes, and exactly the subset the fork's front end hands it
// (ext/opfs/00_frontend.js): `available`, `mkdir`, `readDir`, `lstat`,
// `remove`, `rename`, `open` and `estimate`, all asynchronous but
// `available`. (The sync forms and `watch` come with the sync access handle
// and `FileSystemObserver`, later phases of the fork's OPFS.)
//
// The fork's ops (ext/opfs/lib.rs) are the model, check for check:
// - every path is relative to the origin folder, `/`-separated, and each
//   component must be a name of the factory's on-disk encoding
//   (`isEncodedName`): no `..`, no `.`, no absolute path, no separator, no
//   drive prefix, no Windows device name (a `TypeError` otherwise);
// - no symlink beneath the origin folder is followed: each folder on the
//   way is `lstat`ed, and one that is a symlink fails the call with
//   `NotFound`; a symlink as the last component is absent (`lstat`,
//   `readDir`, `remove`, `rename` and `open` report `NotFound`).
// Without `O_NOFOLLOW` in the public API, the checks are `lstat` then act:
// something else that can write the folder can race them (README).
//
// Files are `Deno.FsFile`s from `Deno.open`, which record their path:
// `FsFile.stat()` checks read permission on it, so the folder needs
// `--allow-read` as well as `--allow-write`. A permission refusal is
// rethrown as `Deno.errors.NotCapable` with the grants the shim needs in its
// message; it is never reported as anything else (in particular, never as a
// lock conflict: the factory treats only a missing lock file as "not
// current").

import { statfs } from "node:fs/promises";
import { joinPath, type Origin } from "./origin.ts";

/** The longest name on disk, in bytes (lib.rs `MAX_NAME_BYTES`). */
export const MAX_NAME_BYTES = 255;

/** Windows device names (lib.rs `RESERVED_NAMES`). */
const RESERVED_NAMES = new Set([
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

/** Whether `name` is a well-formed name of the on-disk encoding (lib.rs
 * `is_encoded_name`): 1 to 255 bytes of lowercase ASCII letters, digits,
 * `-`, `_`, `.` and `%XX` escapes (uppercase hex), not starting or ending
 * with `.`, and not a Windows device name before its first `.`. */
export function isEncodedName(name: string): boolean {
  if (name.length === 0 || name.length > MAX_NAME_BYTES) return false;
  if (name[0] === "." || name[name.length - 1] === ".") return false;
  const isHex = (c: string) => (c >= "0" && c <= "9") || (c >= "A" && c <= "F");
  for (let i = 0; i < name.length;) {
    const c = name[i];
    if (
      (c >= "a" && c <= "z") || (c >= "0" && c <= "9") || c === "-" ||
      c === "_" || c === "."
    ) {
      i += 1;
    } else if (c === "%") {
      if (i + 2 >= name.length) return false;
      if (!isHex(name[i + 1]) || !isHex(name[i + 2])) return false;
      i += 3;
    } else {
      return false;
    }
  }
  return !RESERVED_NAMES.has(name.split(".")[0]);
}

/** The components of `rel`, each checked (lib.rs `checked_join`). */
export function checkedComponents(rel: string): string[] {
  if (typeof rel !== "string") {
    throw new TypeError(`Invalid origin private file system path: ${rel}`);
  }
  const components = rel.split("/");
  for (const name of components) {
    if (!isEncodedName(name)) {
      throw new TypeError(
        `Invalid origin private file system path: ${JSON.stringify(rel)}`,
      );
    }
  }
  return components;
}

/** The file the factory gets from `open()`: `Deno.FsFile`'s members it
 * uses. */
export interface OpfsFile {
  read(buffer: Uint8Array): Promise<number | null>;
  write(bytes: Uint8Array): Promise<number>;
  seek(offset: number | bigint, whence: Deno.SeekMode): Promise<number>;
  truncate(length?: number): Promise<void>;
  sync(): Promise<void>;
  stat(): Promise<Deno.FileInfo>;
  tryLock(exclusive?: boolean): Promise<boolean>;
  unlock(): Promise<void>;
  close(): void;
}

export interface OpfsEntry {
  name: string;
  isFile: boolean;
  isDirectory: boolean;
  isSymlink: boolean;
}

export interface OpfsStat {
  isFile: boolean;
  isDirectory: boolean;
  isSymlink: boolean;
  size: number;
  mtime: Date | null;
  ino: number | null;
}

export interface OpenOptions {
  read?: boolean;
  write?: boolean;
  create?: boolean;
  createNew?: boolean;
  truncate?: boolean;
}

/** The `fs` of `createOpfs(fs, env)`. */
export interface OpfsFs {
  available(): boolean;
  mkdir(path: string, options?: { recursive?: boolean }): Promise<void>;
  readDir(path: string): Promise<OpfsEntry[]>;
  lstat(path: string): Promise<OpfsStat>;
  remove(path: string, options?: { recursive?: boolean }): Promise<void>;
  rename(from: string, to: string): Promise<void>;
  open(path: string, options?: OpenOptions): Promise<OpfsFile>;
  estimate(): Promise<{ usage: number; available: number }>;
}

function notFound(path: string): Error {
  return new Deno.errors.NotFound(`No such file or directory: ${path}`);
}

function isNotFound(err: unknown): boolean {
  return err instanceof Deno.errors.NotFound ||
    (err as { code?: string })?.code === "ENOENT";
}

/** A permission refusal with the grants the shim needs; any other error
 * as it is. */
function withGrantHint(err: unknown, folder: string): unknown {
  if (err instanceof Deno.errors.NotCapable) {
    if (err.message.includes("origin private file system")) return err;
    return new Deno.errors.NotCapable(
      `${err.message} (the origin private file system reads and writes its folder with this program's permissions: run with --allow-read=${folder} --allow-write=${folder})`,
    );
  }
  return err;
}

/** `lstat`, with a symlink and a missing entry both `null`. */
async function entry(path: string): Promise<Deno.FileInfo | null> {
  let stat;
  try {
    stat = await Deno.lstat(path);
  } catch (err) {
    if (err instanceof Deno.errors.NotFound) return null;
    throw err;
  }
  return stat.isSymlink ? null : stat;
}

/** Checks the folders between `base` and the last of `components`: each
 * must be a folder, not a symlink (lib.rs `check_parents`). A missing one
 * fails with `NotFound`, unless `missingOk` (a recursive `mkdir` creates
 * it). */
async function checkParents(
  base: string,
  components: string[],
  missingOk: boolean,
): Promise<void> {
  let current = base;
  for (let i = 0; i < components.length - 1; i++) {
    current = joinPath(current, components[i]);
    let stat;
    try {
      stat = await Deno.lstat(current);
    } catch (err) {
      if (missingOk && err instanceof Deno.errors.NotFound) return;
      throw err;
    }
    if (stat.isSymlink) throw notFound(current);
    if (!stat.isDirectory) {
      throw new Deno.errors.NotADirectory(`Not a directory: ${current}`);
    }
  }
}

/** The bytes of the files under `path`, symlinks not followed. */
async function usage(path: string): Promise<number> {
  let total = 0;
  let entries;
  try {
    entries = await Array.fromAsync(Deno.readDir(path));
  } catch (err) {
    if (err instanceof Deno.errors.NotFound) return 0;
    throw err;
  }
  for (const child of entries) {
    if (child.isSymlink) continue;
    const childPath = joinPath(path, child.name);
    if (child.isDirectory) {
      total += await usage(childPath);
    } else if (child.isFile) {
      try {
        total += (await Deno.lstat(childPath)).size;
      } catch (err) {
        // removed meanwhile
        if (!(err instanceof Deno.errors.NotFound)) throw err;
      }
    }
  }
  return total;
}

/** The bytes free to this user on the volume of `folder` (created first
 * when missing: the fork walks up to an existing ancestor, which a shim
 * can't read without a grant above the folder). */
async function available(folder: string): Promise<number> {
  const freeSpace = async () => {
    try {
      return await statfs(folder);
    } catch (err) {
      if (
        err instanceof Deno.errors.NotCapable && err.message.includes("sys")
      ) {
        throw new Deno.errors.NotCapable(
          `${err.message} (the origin private file system's estimate() reads the free space of its folder's volume: run with --allow-sys=statfs)`,
        );
      }
      throw err;
    }
  };
  let stats;
  try {
    stats = await freeSpace();
  } catch (err) {
    if (!isNotFound(err)) throw err;
    await Deno.mkdir(folder, { recursive: true });
    stats = await freeSpace();
  }
  return Number(stats.bavail) * Number(stats.bsize);
}

/** A `Deno.FsFile` whose permission refusals carry the grant hint. */
function wrapFile(file: Deno.FsFile, folder: string): OpfsFile {
  const hint = async <T>(operation: () => Promise<T>): Promise<T> => {
    try {
      return await operation();
    } catch (err) {
      throw withGrantHint(err, folder);
    }
  };
  return {
    read: (buffer) => hint(() => file.read(buffer)),
    write: (bytes) => hint(() => file.write(bytes)),
    seek: (offset, whence) => hint(() => file.seek(offset, whence)),
    truncate: (length) => hint(() => file.truncate(length)),
    sync: () => hint(() => file.sync()),
    stat: () => hint(() => file.stat()),
    tryLock: (exclusive) => hint(() => file.tryLock(exclusive)),
    unlock: () => hint(() => file.unlock()),
    close: () => file.close(),
  };
}

/** The `fs` over the origin folder `origin` decides. */
export function createDenoFs(origin: Origin): OpfsFs {
  /** Runs `operation` with the origin folder and the checked path's
   * components; permission refusals get the grant hint. */
  async function at<T>(
    rel: string,
    operation: (
      folder: string,
      components: string[],
      path: string,
    ) => Promise<T>,
  ): Promise<T> {
    const components = checkedComponents(rel);
    const folder = await origin.folder();
    try {
      return await operation(
        folder,
        components,
        joinPath(folder, ...components),
      );
    } catch (err) {
      throw withGrantHint(err, folder);
    }
  }

  const fs: OpfsFs = {
    available: () => origin.available,

    mkdir: (rel, options) =>
      at(rel, async (folder, components, path) => {
        const recursive = !!options?.recursive;
        await checkParents(folder, components, recursive);
        await Deno.mkdir(path, { recursive });
      }),

    readDir: (rel) =>
      at(rel, async (folder, components, path) => {
        await checkParents(folder, components, false);
        const stat = await entry(path);
        if (stat === null) throw notFound(path);
        if (!stat.isDirectory) {
          throw new Deno.errors.NotADirectory(`Not a directory: ${path}`);
        }
        const out: OpfsEntry[] = [];
        for await (const child of Deno.readDir(path)) {
          out.push({
            name: child.name,
            isFile: child.isFile,
            isDirectory: child.isDirectory,
            isSymlink: child.isSymlink,
          });
        }
        return out;
      }),

    lstat: (rel) =>
      at(rel, async (folder, components, path) => {
        await checkParents(folder, components, false);
        const stat = await entry(path);
        if (stat === null) throw notFound(path);
        return {
          isFile: stat.isFile,
          isDirectory: stat.isDirectory,
          isSymlink: false,
          size: stat.size,
          mtime: stat.mtime,
          ino: stat.ino,
        };
      }),

    remove: (rel, options) =>
      at(rel, async (folder, components, path) => {
        await checkParents(folder, components, false);
        if ((await entry(path)) === null) throw notFound(path);
        await Deno.remove(path, { recursive: !!options?.recursive });
      }),

    rename: async (from, to) => {
      const toComponents = checkedComponents(to);
      await at(from, async (folder, components, path) => {
        await checkParents(folder, components, false);
        if ((await entry(path)) === null) throw notFound(path);
        await checkParents(folder, toComponents, false);
        await Deno.rename(path, joinPath(folder, ...toComponents));
      });
    },

    open: (rel, options = {}) =>
      at(rel, async (folder, components, path) => {
        await checkParents(folder, components, false);
        const create = !!options.create;
        const createNew = !!options.createNew;
        if (!createNew) {
          // With createNew the open itself refuses an existing entry, a
          // symlink too.
          let stat;
          try {
            stat = await Deno.lstat(path);
          } catch (err) {
            if (!(create && err instanceof Deno.errors.NotFound)) throw err;
          }
          if (stat?.isSymlink) throw notFound(path);
          if (stat?.isDirectory) {
            throw new Deno.errors.IsADirectory(`Is a directory: ${path}`);
          }
        }
        const file = await Deno.open(path, {
          read: !!options.read,
          write: !!options.write,
          create,
          createNew,
          truncate: !!options.truncate,
        });
        return wrapFile(file, folder);
      }),

    estimate: async () => {
      const folder = await origin.folder();
      try {
        return {
          usage: await usage(folder),
          available: await available(folder),
        };
      } catch (err) {
        throw withGrantHint(err, folder);
      }
    },
  };
  return Object.freeze(fs);
}
