# The Origin Private File System for Dodo

`navigator.storage.getDirectory()` and the rest of the
[File System](https://fs.spec.whatwg.org/) and
[Storage](https://storage.spec.whatwg.org/) APIs for Dodo, which has none built
in: `StorageManager` (`getDirectory()`, `estimate()`, `persist()`,
`persisted()`), `FileSystemHandle`, `FileSystemDirectoryHandle`,
`FileSystemFileHandle` and `FileSystemWritableFileStream`. The shim is plain
TypeScript over the public `Deno.*` file APIs: no change to the runtime, no
native library, no FFI. It addresses
[dodo#24](https://github.com/are-we-dodo-yet/dodo/issues/24).

Terms used in the code: _front end A_ is the built-in `ext/opfs` of the
Denext-Deno fork; _front end B_ is this shim. Both run the same factory,
`createOpfs(fs, env)` (`vendor/01_opfs.js`, copied from the fork), so the
classes behave the same apart from the
[differences](#differences-from-the-built-in-opfs) below, and both keep an
origin's files in the same folder with the same names on disk: a tree written by
one reads the same in the other.

## Quick start

```ts
// app.ts
import "./auxiliary-js/opfs/auto.ts";

const root = await navigator.storage.getDirectory();
const file = await root.getFileHandle("notes.txt", { create: true });
const writable = await file.createWritable();
await writable.write("hello");
await writable.close();
console.log(await (await file.getFile()).text());
```

```sh
DIR=$(deno info --json | jq -r .denoDir)/location_data/opfs
deno run --location=https://example.com \
  --allow-read=$DIR --allow-write=$DIR --allow-env=DENO_DIR,OPFS_DIR \
  app.ts
```

Or name the folder yourself, which needs no `DENO_DIR`:

```sh
OPFS_DIR=$HOME/.local/share/my-app/opfs deno run \
  --allow-read=$HOME/.local/share/my-app/opfs \
  --allow-write=$HOME/.local/share/my-app/opfs \
  --allow-env=OPFS_DIR app.ts
```

To pass things in code instead of the environment:

```ts
import { install } from "./auxiliary-js/opfs/mod.ts";

const opfs = install({ dir: "/var/lib/my-app/opfs" });
const root = await navigator.storage.getDirectory();
// ...
opfs.dispose(); // removes the globals again
```

`install(options)` defines the globals (non-enumerable, as a runtime's) and
`navigator.storage` where they are missing, and returns the API:

- `dir`: the origin folder itself (a path or a `file:` URL).
- `storageKey`: the storage key whose folder to use (`null`: none, so
  `getDirectory()` rejects with `SecurityError`).
- `denoDir`: Deno's cache folder, instead of `DENO_DIR`.
- `quotaCap`: the most `estimate()` reports as the quota, in bytes (default: no
  bound but the volume's free space).
- `replace` (default `false`): replace globals that already exist (the
  Denext-Deno fork's built-in OPFS).

`load(options)` builds the same API without touching any global (`api.storage`,
`api.classes.FileSystemDirectoryHandle`, ...).

## The origin folder

By default, as the Denext-Deno fork chooses it:

```
$DENO_DIR/location_data/opfs/<SHA-256 hex of the storage key>/
  root/    the tree (names in the portable encoding below)
  swap/    the scratch files of createWritable(), never listed
  locks/   one lock file per locked entry, named by the SHA-256 of its path
```

The storage key is `--location`'s origin (`https://example.com`), else the main
module's URL (`file:///home/me/app.ts`). It's the hash the fork's
`get_opfs_dir_for_key` (`cli/lib/worker.rs`) computes, beside `localStorage`'s
and the Cache API's folders. A `--location` with an opaque origin has no storage
key: `getDirectory()` rejects with `SecurityError`, as an opaque-origin browser
context does.

What decides, first to last: `install({ dir })`, `install({ storageKey })`,
`OPFS_DIR`, then the storage key above. `DENO_DIR` is read as Deno reads it;
when it's unset, Deno's default cache folder (`$HOME/Library/Caches/deno` on
macOS, `$XDG_CACHE_HOME/deno` or `$HOME/.cache/deno` on Linux,
`%LOCALAPPDATA%\deno` on Windows) needs `--allow-env` of those variables too.
Environment variables count only when `--allow-env` grants them: the shim asks
`Deno.permissions.querySync` and never prompts, so one that isn't granted counts
as unset.

## Grants

The shim reads and writes the origin folder with the program's own permissions.
Run with:

```sh
--allow-read=<folder> --allow-write=<folder> --allow-env=DENO_DIR,OPFS_DIR
```

plus `--allow-sys=statfs` for `estimate()` (it reads the volume's free space
through `node:fs`'s `statfs`). `<folder>` may be the origin folder itself or any
folder above it, such as `$DENO_DIR/location_data/opfs`.

- **Both read and write are needed.** Every lookup `lstat`s the path, and the
  files the shim opens with `Deno.open` record their path: `FsFile.stat()`
  checks read permission on it, which a writable's lock check calls.
- **A missing grant says which.** A permission refusal is rethrown with the
  grants the shim needs in its message (the factory reports it as a
  `NoModificationAllowedError`). It is never turned into anything else: only a
  missing lock file means "not current", so a missing grant is never reported as
  a lock conflict.
- **Every grant is the user's.** The built-in OPFS needs no grant, like
  `localStorage`; a shim can only use the program's. A grant on the folder lets
  the rest of the program read and write it too: `Deno.readFile` is as allowed
  there as the shim is.

## Limits

- **Handles can't go through `postMessage`.** A shim can't extend structured
  clone, so `postMessage(handle)` and `structuredClone(handle)` don't give a
  handle back. Each worker imports the shim and calls `getDirectory()` itself.
- **A worker has no storage key of its own.** Its `Deno.mainModule` and
  `location` are the worker's, not the program's, so a worker needs `OPFS_DIR`,
  `install({ dir })` or `install({ storageKey })`; with none, `getDirectory()`
  rejects with `SecurityError`. Workers of one origin share the folder's locks
  (they're the OS's) and nothing else.
- **Names take at most 255 bytes on disk.** Names are stored in a portable
  encoding: lowercase ASCII letters, digits, `-`, `_` and an inner `.` stay as
  they are; every other byte of the name's UTF-8 is `%XX` (an uppercase letter,
  any other Unicode, a leading or trailing `.`, `%`), and a Windows device name
  (`con`, `nul`, `com1`, ...) gets its first letter escaped. So the same tree is
  the same files on Linux, macOS and Windows, but `"A".repeat(86)` is already
  too long. A longer name is a `TypeError`.
- **`getFile()` is a snapshot read into memory.** The `File` holds the file's
  bytes at the time of the call, with `lastModified` from its modification time;
  later writes don't change it. A large file takes that much memory.
- **Symlinks are absent.** An entry that is a symlink is never listed, opened or
  followed, and a folder on the way that is one fails the call with
  `NotFoundError`. The public API has no `O_NOFOLLOW`, so the checks are `lstat`
  then act: something else that can write the folder can race them.
- **Not yet:** `FileSystemSyncAccessHandle` (`createSyncAccessHandle()`) and
  `FileSystemObserver` come with the fork's later OPFS phases, and with them the
  sync forms of `fs` and `watch`.

## Differences from the built-in OPFS

`DELTAS` in `env.ts` (`api.deltas`) lists them:

- Grants: the shim needs `--allow-read` / `--allow-write` of the folder; the
  built-in one needs none.
- Storage key: the built-in OPFS takes a `deno.json`'s URL before the main
  module. A shim can't see the config file: pass `storageKey` (the `deno.json`'s
  `file:` URL) or `dir` to share the built-in one's folder.
- Workers: no storage key of their own (above).
- Handles through `postMessage`: not with a shim (above).
- Symlink checks: `lstat` then act, without `O_NOFOLLOW` (above).
- `File`, `Blob`, `DOMException`, streams and `crypto` are the globals as they
  were when the shim was loaded, and the primordials are captured then too;
  webidl's `isProxy` and the `ArrayBuffer` checks come from `node:util/types`.

## Tests

Run from this directory (`auxiliary-js/opfs`; its `deno.json` has the imports
and tasks). Dodo's `cargo test` harness doesn't run these.

```sh
deno task check          # type-check
deno task test           # the API, locks (also between processes), origin
                         # folders, symlinks, grants, install(), a worker
deno task vendor:check   # vendor/ matches the pinned fork commit
```

`deno task test` grants
`--allow-read --allow-write --allow-env --allow-run
--allow-sys=statfs`: the
tests narrow the grants per test (`Deno.test`'s `permissions`) and start child
processes of the same runtime (`Deno.execPath()`) with only the grants the shim
needs. `vendor:check` reads the fork from GitHub at the pinned commit, or from a
local checkout: `deno task vendor:check /path/to/fork` or
`OPFS_FORK_DIR=/path/to/fork` (`vendor/VENDORED.md`).

## License

The shim (every file here except `vendor/`) is written by Brainwires and
licensed MIT, as its file headers say. The files in `vendor/` keep their own
headers (`vendor/VENDORED.md`).
