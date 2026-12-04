// Copyright 2026 Brainwires. MIT license.
// deno-lint-ignore-file no-explicit-any

// A second process of the origin in OPFS_DIR: takes an exclusive writable
// on <args[0]>/cross, prints "locked", waits for a line on stdin, then
// writes and commits. Run with --allow-env=OPFS_DIR and --allow-read /
// --allow-write of the folder.

import "../../auto.ts";

const root = await (navigator as any).storage.getDirectory();
const dir = await root.getDirectoryHandle(Deno.args[0]);
const file = await dir.getFileHandle("cross");
const writable = await file.createWritable({ mode: "exclusive" });
console.log("locked");
await Deno.stdin.read(new Uint8Array(1));
await writable.write("from the child");
await writable.close();
