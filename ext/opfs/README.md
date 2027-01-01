# deno_opfs

The Origin Private File System for Deno (WHATWG File System, Storage):
`navigator.storage` (`StorageManager`: `getDirectory()`, `estimate()`,
`persist()`, `persisted()`), `FileSystemHandle`, `FileSystemDirectoryHandle`,
`FileSystemFileHandle` and `FileSystemWritableFileStream`, as globals of windows
and workers.

- `01_opfs.js` is the web surface, a factory `createOpfs(fs, env)` over a small
  file API (`fs`, a subset of `Deno.*` in shape) and the runtime classes it uses
  (`env`). It keeps no module state and imports nothing, so tests can also drive
  it against custom `Deno.*`-shaped backends. Its header comment is the
  contract.
- `00_frontend.js` is the built-in front end: `fs` from the ops in `lib.rs`,
  `env` from the runtime's internal modules.
- `lib.rs` holds the ops. Each takes a path relative to the program's origin
  folder (`<DENO_DIR>/location_data/opfs/<hash of the storage key>`), joined
  with a checked join (encoded names only: no `..`, no absolute path, no
  separator), never follows a symlink, and needs no permission grant.

The storage key is the one `localStorage` uses: `--location`, else the
`deno.json`, else the main module. A program without one (a compiled program
with no data folder) gets `SecurityError` from `getDirectory()`.
