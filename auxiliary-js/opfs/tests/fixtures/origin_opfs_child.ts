// Copyright 2026 Brainwires. MIT license.
// deno-lint-ignore-file no-explicit-any

// Through auto.ts, with the default origin folder: `write` writes
// `location.origin` to the root's file "who"; `list` prints the root's
// files and their text as JSON (["who=<text>", ...]).

import "../../auto.ts";

const root = await (navigator as any).storage.getDirectory();
if (Deno.args[0] === "write") {
  const file = await root.getFileHandle("who", { create: true });
  const writable = await file.createWritable();
  await writable.write(location.origin);
  await writable.close();
} else {
  const out = [];
  for await (const [name, handle] of root) {
    out.push(name + "=" + await (await handle.getFile()).text());
  }
  console.log(JSON.stringify(out.sort()));
}
