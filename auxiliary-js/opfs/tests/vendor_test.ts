// Copyright 2026 Brainwires. MIT license.

// The vendored files and the sync tool: the edits are whole lines, the
// pinned commit is the one VENDORED.md names, the primordials and webidl run
// over front end B's env, and `fs` has exactly the members the fork's front
// end hands the factory. (`deno task vendor:check` compares vendor/ with the
// fork itself.)

import {
  assert,
  assertEquals,
  assertStringIncludes,
  assertThrows,
} from "@std/assert";
import { capturePrimordials, createEnv, createWebidl } from "../env.ts";
import { createDenoFs } from "../fs.ts";
import { resolveOrigin } from "../origin.ts";
import { FILES, FORK_COMMIT, transform } from "../tools/sync_vendor.ts";

const vendor = new URL("../vendor/", import.meta.url);

Deno.test("vendor: the edits replace whole lines, one for one", () => {
  const factory = FILES.find((file) => file.to === "01_opfs.js")!;
  const source = [
    "// header",
    '/// <reference path="../../core/internal.d.ts" />',
    "",
    "(function () {",
    "  (function () {",
    "(function () {",
    "})();",
  ].join("\n");
  const out = transform(factory, source).split("\n");
  assertEquals(out.length, 7);
  assertEquals(out[1], "// (vendored: the fork's reference directive removed)");
  assertEquals(out[3], "export default (function () {");
  // only the first top-level line
  assertEquals(out[4], "  (function () {");
  assertEquals(out[5], "(function () {");
  assertThrows(() => transform(factory, "no factory here"), Error, "shape");
});

Deno.test("vendor: each vendored file carries the edits and nothing else of the fork's directives", async () => {
  for (const file of FILES) {
    const text = await Deno.readTextFile(new URL(file.to, vendor));
    const lines = text.split("\n");
    assertEquals(
      lines.filter((line) => line === file.replace).length,
      1,
      `${file.to}: one default export line`,
    );
    assert(
      !lines.some((line) => line.startsWith("/// <reference")),
      `${file.to}: no reference directive`,
    );
  }
});

Deno.test("vendor: VENDORED.md names the pinned commit", async () => {
  assert(/^[0-9a-f]{40}$/.test(FORK_COMMIT), FORK_COMMIT);
  const notes = await Deno.readTextFile(new URL("VENDORED.md", vendor));
  assertStringIncludes(notes, FORK_COMMIT);
  for (const file of FILES) {
    assertStringIncludes(notes, `\`${file.to}\``);
    assertStringIncludes(notes, `\`${file.from}\``);
  }
});

Deno.test("vendor: primordials are captured without writing the global object", () => {
  const before = Object.getOwnPropertyDescriptor(globalThis, "__bootstrap");
  const primordials = capturePrimordials();
  assertEquals(
    Object.getOwnPropertyDescriptor(globalThis, "__bootstrap"),
    before,
  );
  assertEquals(primordials.ArrayPrototypeMap([1, 2], (x: number) => x * 2), [
    2,
    4,
  ]);
  assert(Object.isFrozen(primordials));
  // what 01_opfs.js destructures
  for (
    const name of [
      "AsyncGeneratorPrototype",
      "SafeSet",
      "SafeWeakMap",
      "TypedArrayPrototypeGetBuffer",
      "TypedArrayPrototypeSubarray",
      "uncurryThis",
    ]
  ) {
    assert(primordials[name] !== undefined, name);
  }
});

Deno.test("vendor: webidl runs over node:util/types", () => {
  const webidl = createWebidl(capturePrimordials(), {});
  assertEquals(webidl.converters.DOMString(5), "5");
  assertEquals(webidl.converters["unsigned long long"]("12"), 12);
  assertThrows(() => webidl.converters.BufferSource("x"), TypeError);
  for (
    const name of [
      "createDictionaryConverter",
      "createEnumConverter",
      "createNullableConverter",
      "configureInterface",
      "illegalConstructor",
      "requiredArguments",
    ]
  ) {
    assertEquals(typeof webidl[name], "function", name);
  }
});

Deno.test("vendor: the env has every member the factory's header lists", () => {
  const env = createEnv();
  for (
    const name of [
      "primordials",
      "webidl",
      "DOMException",
      "File",
      "BlobPrototype",
      "WritableStream",
      "WritableStreamDefaultWriter",
      "crypto",
      "isWorker",
      "quotaCap",
    ]
  ) {
    assert(name in env, name);
  }
  for (const name of ["encode", "decode", "isAnyArrayBuffer", "isDataView"]) {
    assertEquals(typeof env.core[name], "function", name);
  }
  assertEquals(env.isWorker, false);
});

// The fork's 00_frontend.js passes exactly these (the sync forms and watch
// come in later phases).
Deno.test("vendor: fs has exactly the members the fork's front end passes", () => {
  const fs = createDenoFs(resolveOrigin({ storageKey: null }));
  assertEquals(Object.keys(fs).sort(), [
    "available",
    "estimate",
    "lstat",
    "mkdir",
    "open",
    "readDir",
    "remove",
    "rename",
  ]);
  assert(Object.isFrozen(fs));
  assertEquals(fs.available(), false);
});
