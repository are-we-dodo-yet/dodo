// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// Copies the W3C WebRTC factories and the two runtime files they need
// (primordials, webidl) from a Denext-Deno fork checkout into
// auxiliary-js/webrtc/vendor/, with the same one-line edits every time, so
// the vendored copies can be re-synced and checked mechanically:
//
//   cd auxiliary-js/webrtc
//   deno run --allow-read --allow-write tools/sync_vendor.ts <fork checkout>
//   deno run --allow-read tools/sync_vendor.ts --check <fork checkout>
//
// The edits replace whole lines, one for one, so line numbers (and stack
// traces) match the fork's files:
// - a `/// <reference path=...>` line becomes a comment (the referenced
//   .d.ts is the fork's, not ours);
// - the factories' top-level `(function () {` becomes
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
// Update VENDORED.md (fork commit) with each sync.

export interface VendoredFile {
  /** Path in the fork checkout. */
  from: string;
  /** File name under auxiliary-js/webrtc/vendor/. */
  to: string;
  /** The top-level line that becomes the default export. */
  open: string;
  /** What that line becomes. */
  replace: string;
  /** Extra one-for-one line replacements. */
  extra?: Record<string, string>;
}

const FACTORY_OPEN = "(function () {";

export const FILES: VendoredFile[] = [
  ...[
    "01_webrtc.js",
    "02_media_devices.js",
    "03_encoded_transform.js",
    "04_sframe.js",
    "05_transfer.js",
    "06_identity.js",
  ].map((name) => ({
    from: `ext/webrtc/${name}`,
    to: name,
    open: FACTORY_OPEN,
    replace: "export default (function () {",
  })),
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
];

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

async function main(args: string[]) {
  const check = args[0] === "--check";
  const fork = check ? args[1] : args[0];
  if (!fork) {
    console.error(
      "usage: sync_vendor.ts [--check] <Denext-Deno fork checkout>",
    );
    Deno.exit(2);
  }
  const vendor = new URL("../vendor/", import.meta.url);
  let stale = 0;
  for (const file of FILES) {
    const source = await Deno.readTextFile(`${fork}/${file.from}`);
    const expected = transform(file, source);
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
          `stale: auxiliary-js/webrtc/vendor/${file.to} (from ${file.from})`,
        );
        stale++;
      }
    } else {
      await Deno.writeTextFile(target, expected);
      console.log(`auxiliary-js/webrtc/vendor/${file.to} <- ${file.from}`);
    }
  }
  if (stale > 0) Deno.exit(1);
}

if (import.meta.main) await main(Deno.args);
