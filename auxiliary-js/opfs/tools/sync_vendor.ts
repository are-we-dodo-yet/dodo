// Copyright 2026 Brainwires. MIT license.

// Copies the Origin Private File System factory and the two runtime files it
// needs (primordials, webidl) from the Denext-Deno fork, at the commit
// pinned below, into auxiliary-js/opfs/vendor/, with the same one-line edits
// every time, so the vendored copies can be re-synced and checked
// mechanically:
//
//   cd auxiliary-js/opfs
//   deno task vendor:sync                     # from GitHub, at FORK_COMMIT
//   deno task vendor:check                    # exits 1 when vendor/ differs
//   deno task vendor:sync /path/to/fork       # from a local fork checkout
//   OPFS_FORK_DIR=/path/to/fork deno task vendor:check
//
// From a local checkout the files are read at FORK_COMMIT with
// `git -C <checkout> show <commit>:<path>` (never the working tree, which may
// hold uncommitted changes), so the commit needn't be pushed yet. Without
// one they are fetched from raw.githubusercontent.com at FORK_COMMIT.
//
// The edits replace whole lines, one for one, so line numbers (and stack
// traces) match the fork's files (the same edits as
// auxiliary-js/webrtc/tools/sync_vendor.ts):
// - a `/// <reference path=...>` line becomes a comment (the referenced
//   .d.ts is the fork's, not ours);
// - the factory's top-level `(function () {` becomes
//   `export default (function () {`, so the script's value is the module's
//   default export;
// - webidl's becomes `export default (__bootstrap) => (function () {`: it
//   reads `core`, `internals` and `primordials` from `__bootstrap`, which the
//   shim passes in;
// - primordials' `"use strict";` (a module is strict) becomes a comment and
//   its `(() => {` becomes `export default (globalThis) => (() => {`: it
//   publishes itself as `globalThis.__bootstrap.primordials`, so the shim
//   passes an object whose prototype is the real global, reads the result
//   back, and the real global is never written.
//
// To move to a new fork commit: change FORK_COMMIT, run vendor:sync, update
// vendor/VENDORED.md, and read the factory's header comment for new `fs` or
// `env` members (fs.ts and env.ts must provide every one).

/** The fork's GitHub repository. */
export const FORK_REPO = "Brainwires/deno";

/** The fork commit vendor/ is synced from (branch `feat/opfs`). */
export const FORK_COMMIT = "79e11c3e129a229008b27e7ba47feef692de18b9";

/** The environment variable naming a local fork checkout. */
export const FORK_DIR_ENV = "OPFS_FORK_DIR";

export interface VendoredFile {
  /** Path in the fork checkout. */
  from: string;
  /** File name under auxiliary-js/opfs/vendor/. */
  to: string;
  /** The top-level line that becomes the default export. */
  open: string;
  /** What that line becomes. */
  replace: string;
  /** Extra one-for-one line replacements. */
  extra?: Record<string, string>;
}

const FACTORY_OPEN = "(function () {";

export const FILES: readonly VendoredFile[] = Object.freeze([
  {
    from: "ext/opfs/01_opfs.js",
    to: "01_opfs.js",
    open: FACTORY_OPEN,
    replace: "export default (function () {",
  },
  {
    from: "ext/webidl/00_webidl.js",
    to: "00_webidl.js",
    open: FACTORY_OPEN,
    replace: "export default (__bootstrap) => (function () {",
  },
  {
    from: "libs/core/00_primordials.js",
    to: "00_primordials.js",
    open: "(() => {",
    replace: "export default (globalThis) => (() => {",
    extra: {
      '"use strict";':
        '// (vendored: "use strict" removed; a module is strict)',
    },
  },
]);

const REFERENCE = /^\/\/\/ <reference path=".*" \/>$/;
const REFERENCE_REPLACEMENT =
  "// (vendored: the fork's reference directive removed)";

/** The vendored text of `source` (a fork file's text). */
export function transform(file: VendoredFile, source: string): string {
  const lines = source.split("\n");
  let opened = false;
  for (let i = 0; i < lines.length; ++i) {
    const line = lines[i];
    if (REFERENCE.test(line)) {
      lines[i] = REFERENCE_REPLACEMENT;
    } else if (!opened && line === file.open) {
      lines[i] = file.replace;
      opened = true;
    } else if (file.extra && Object.hasOwn(file.extra, line)) {
      lines[i] = file.extra[line];
    }
  }
  if (!opened) {
    throw new Error(
      `${file.from}: no top-level \`${file.open}\` line; the file's shape changed, update tools/sync_vendor.ts`,
    );
  }
  return lines.join("\n");
}

/** Reads a fork file at FORK_COMMIT. */
export type ForkReader = (path: string) => Promise<string>;

/** Reads from a local fork checkout, at `commit` (`git show`). */
export function localReader(
  checkout: string,
  commit = FORK_COMMIT,
): ForkReader {
  return async (path) => {
    const { success, stdout, stderr } = await new Deno.Command("git", {
      args: ["-C", checkout, "show", `${commit}:${path}`],
      stdout: "piped",
      stderr: "piped",
    }).output();
    if (!success) {
      throw new Error(
        `git show ${commit}:${path} in ${checkout} failed (is the commit in that checkout?): ${
          new TextDecoder().decode(stderr).trim()
        }`,
      );
    }
    return new TextDecoder().decode(stdout);
  };
}

/** Reads from GitHub, at `commit`. */
export function githubReader(
  repo = FORK_REPO,
  commit = FORK_COMMIT,
): ForkReader {
  return async (path) => {
    const url = `https://raw.githubusercontent.com/${repo}/${commit}/${path}`;
    const response = await fetch(url);
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(
        `${url}: HTTP ${response.status} (is ${commit} pushed? Pass a local fork checkout instead)`,
      );
    }
    return await response.text();
  };
}

/** `OPFS_FORK_DIR`, when it is set and readable without a prompt. */
function forkDirFromEnv(): string | undefined {
  try {
    const state = Deno.permissions.querySync({
      name: "env",
      variable: FORK_DIR_ENV,
    }).state;
    if (state !== "granted") return undefined;
    return Deno.env.get(FORK_DIR_ENV) || undefined;
  } catch {
    return undefined;
  }
}

async function main(args: string[]) {
  const check = args.includes("--check");
  const rest = args.filter((arg) => arg !== "--check");
  if (rest.length > 1 || rest.some((arg) => arg.startsWith("-"))) {
    console.error(
      `usage: sync_vendor.ts [--check] [<Denext-Deno fork checkout>]\n` +
        `  (or ${FORK_DIR_ENV}=<checkout>; with neither, GitHub ${FORK_REPO} at ${FORK_COMMIT})`,
    );
    Deno.exit(2);
  }
  const checkout = rest[0] ?? forkDirFromEnv();
  const read = checkout === undefined ? githubReader() : localReader(checkout);
  const source = checkout === undefined
    ? `${FORK_REPO}@${FORK_COMMIT.slice(0, 10)}`
    : `${checkout}@${FORK_COMMIT.slice(0, 10)}`;
  const vendor = new URL("../vendor/", import.meta.url);
  let stale = 0;
  for (const file of FILES) {
    const expected = transform(file, await read(file.from));
    const target = new URL(file.to, vendor);
    if (check) {
      let current = "";
      try {
        current = await Deno.readTextFile(target);
      } catch {
        // Missing: stale.
      }
      if (current !== expected) {
        console.error(
          `stale: auxiliary-js/opfs/vendor/${file.to} (from ${source}:${file.from})`,
        );
        stale++;
      }
    } else {
      await Deno.writeTextFile(target, expected);
      console.log(
        `auxiliary-js/opfs/vendor/${file.to} <- ${source}:${file.from}`,
      );
    }
  }
  if (stale > 0) Deno.exit(1);
  if (check) console.log(`vendor/ matches ${source}`);
}

if (import.meta.main) await main(Deno.args);
