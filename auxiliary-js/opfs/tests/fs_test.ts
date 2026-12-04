// Copyright 2026 Brainwires. MIT license.

// fs.ts, the factory's `fs` over the public Deno.* file APIs: the checked
// join, symlinks treated as absent, and permission refusals that say which
// grants are missing (never a lock conflict).

import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "@std/assert";
import { load } from "../mod.ts";
import { checkedComponents, createDenoFs, isEncodedName } from "../fs.ts";
import { resolveOrigin } from "../origin.ts";
import {
  assertRejectsDom,
  joinPath,
  names,
  uniqueName,
  withDir,
} from "./helpers.ts";

Deno.test("fs: encoded names are the fork's is_encoded_name", () => {
  for (
    const name of [
      "a",
      "file.txt",
      "a.b.c",
      "snake_case-name",
      "0",
      "%2Ehidden",
      "trailing%2E",
      "%41bc",
      "%F0%9F%98%BA",
      "%25",
      "%63on",
      "%63on.txt",
      "console",
      "com10",
      "lpt",
      "root",
      "swap",
      "a".repeat(255),
    ]
  ) {
    assert(isEncodedName(name), `${name} is well-formed`);
  }
  for (
    const name of [
      "",
      ".",
      "..",
      ".hidden",
      "trailing.",
      "Upper",
      "a/b",
      "a\\b",
      "c:",
      "a b",
      "%",
      "%4",
      "%4a",
      "%zz",
      "a%",
      "é",
      "con",
      "CON",
      "con.txt",
      "nul",
      "aux.tar.gz",
      "com1",
      "lpt9.log",
      "a".repeat(256),
    ]
  ) {
    assert(!isEncodedName(name), `${JSON.stringify(name)} is refused`);
  }
});

Deno.test("fs: the join refuses .., absolute paths and separators", async () => {
  const folder = await Deno.makeTempDir({ prefix: "opfs-shim-" });
  try {
    const fs = createDenoFs(resolveOrigin({ dir: folder }));
    for (
      const rel of [
        "",
        "..",
        "root/..",
        "root/../..",
        "/etc",
        "/",
        "root//a",
        "root/./a",
        "./root",
        "root/",
        "C:",
        "c:/x",
        "root\\a",
        "..\\..",
        "Root",
      ]
    ) {
      assertThrows(() => checkedComponents(rel), TypeError, undefined, rel);
      await assertRejects(() => fs.lstat(rel), TypeError, undefined, rel);
      await assertRejects(
        () => fs.open(rel, { read: true }),
        TypeError,
        undefined,
        rel,
      );
      await assertRejects(
        () => fs.mkdir(rel, { recursive: true }),
        TypeError,
        undefined,
        rel,
      );
      await assertRejects(() => fs.rename("root", rel), TypeError);
    }
    // a well-formed path that isn't there
    await assertRejects(() => fs.lstat("root/missing"), Deno.errors.NotFound);
    // nothing was made outside or beside the folder
    assertEquals(await Array.fromAsync(Deno.readDir(folder)), []);
  } finally {
    await Deno.remove(folder, { recursive: true });
  }
});

// A symlink in the folder is absent: not listed, not opened, not followed
// (the fork's opfsSymlinksAreIgnored).
Deno.test({
  name: "fs: a symlink is absent and never followed",
  ignore: Deno.build.os === "windows",
  fn: async () => {
    const outsideDir = await Deno.makeTempDir({ prefix: "opfs-outside-" });
    const outside = joinPath(outsideDir, "outside.txt");
    await Deno.writeTextFile(outside, "outside");
    try {
      await withDir(async (dir, opfs, folder) => {
        await dir.getFileHandle("real", { create: true });
        const here = joinPath(folder, "root", opfs.encodeName(dir.name));
        await Deno.symlink(outside, joinPath(here, "link"));
        await Deno.symlink(outsideDir, joinPath(here, "dirlink"));
        assertEquals(await names(dir), ["real"]);
        await assertRejectsDom(
          () => dir.getFileHandle("link"),
          "NotFoundError",
        );
        await assertRejectsDom(
          () => dir.getDirectoryHandle("dirlink"),
          "NotFoundError",
        );
        const err = await assertRejects(() =>
          dir.getFileHandle("link", { create: true })
        );
        assert(err instanceof DOMException);
        assertStringIncludes(String(err.name), "Error");
        await assertRejectsDom(() => dir.removeEntry("link"), "NotFoundError");
        assertEquals(await Deno.readTextFile(outside), "outside");
      });
    } finally {
      await Deno.remove(outsideDir, { recursive: true });
    }
  },
});

// A folder on the way that became a symlink fails the call with NotFound,
// even for a handle made while it was a real folder.
Deno.test({
  name: "fs: a symlinked folder on the way is not followed",
  ignore: Deno.build.os === "windows",
  fn: async () => {
    const outsideDir = await Deno.makeTempDir({ prefix: "opfs-outside-" });
    await Deno.writeTextFile(joinPath(outsideDir, "f"), "outside");
    try {
      await withDir(async (dir, opfs, folder) => {
        const sub = await dir.getDirectoryHandle("sub", { create: true });
        const subPath = joinPath(
          folder,
          "root",
          opfs.encodeName(dir.name),
          "sub",
        );
        await Deno.remove(subPath);
        await Deno.symlink(outsideDir, subPath);
        await assertRejectsDom(() => sub.getFileHandle("f"), "NotFoundError");
        await assertRejectsDom(
          () => sub.getFileHandle("new", { create: true }),
          "NotFoundError",
        );
        await assertRejectsDom(
          () => sub.getDirectoryHandle("d", { create: true }),
          "NotFoundError",
        );
        assertEquals(
          (await Array.fromAsync(Deno.readDir(outsideDir))).map((e) => e.name),
          ["f"],
        );
        // and locks/ as a symlink: no lock file is made through it
        await Deno.remove(subPath);
        const file = await dir.getFileHandle("w", { create: true });
        await Deno.remove(joinPath(folder, "locks"), { recursive: true })
          .catch(() => {});
        await Deno.symlink(outsideDir, joinPath(folder, "locks"));
        await assertRejectsDom(() => file.createWritable(), "NotFoundError");
        assertEquals(
          (await Array.fromAsync(Deno.readDir(outsideDir))).map((e) => e.name),
          ["f"],
        );
        await Deno.remove(joinPath(folder, "locks"));
      });
    } finally {
      await Deno.remove(outsideDir, { recursive: true });
    }
  },
});

// Without --allow-read of the folder the shim can't look anything up (and
// Deno.open files check read permission in FsFile.stat()). The refusal says
// so; it is never reported as a lock conflict.
const folderForGrants = await Deno.makeTempDir({ prefix: "opfs-grants-" });
await Deno.mkdir(joinPath(folderForGrants, "root"), { recursive: true });
await Deno.mkdir(joinPath(folderForGrants, "swap"), { recursive: true });

function assertGrantError(err: unknown, folder: string): void {
  assert(err instanceof DOMException, `expected a DOMException, got ${err}`);
  assertStringIncludes(err.message, "--allow-read=" + folder);
  assert(!err.message.includes("is locked"), err.message);
  // the spec's permission refusal, never a lock conflict's or a missing entry's
  assertEquals(err.name, "NotAllowedError", err.message);
}

Deno.test({
  name: "fs: no read grant: a clear error, not a lock conflict",
  permissions: { read: false, write: [folderForGrants] },
  fn: async () => {
    const opfs = load({ dir: folderForGrants });
    const root = await opfs.storage.getDirectory();
    const err = await assertRejects(() =>
      root.getFileHandle(uniqueName("f"), { create: true })
    );
    assertGrantError(err, folderForGrants);
  },
});

// Read granted for the tree but not for locks/: the files and handles work,
// and createWritable() fails on the lock file with the grant error, not
// NoModificationAllowedError's "is locked".
Deno.test({
  name: "fs: no read grant on locks/: createWritable() names the grant",
  permissions: {
    read: [
      joinPath(folderForGrants, "root"),
      joinPath(folderForGrants, "swap"),
    ],
    write: [folderForGrants],
  },
  fn: async () => {
    const opfs = load({ dir: folderForGrants });
    const root = await opfs.storage.getDirectory();
    const file = await root.getFileHandle(uniqueName("w"), { create: true });
    const err = await assertRejects(() => file.createWritable());
    assertGrantError(err, folderForGrants);
  },
});

Deno.test({
  name: "fs: no write grant: a clear error",
  permissions: { read: [folderForGrants], write: false },
  fn: async () => {
    const opfs = load({ dir: folderForGrants });
    // getDirectory() makes sure root/ is there, which needs the write grant
    const err = await assertRejects(() => opfs.storage.getDirectory());
    assert(err instanceof DOMException, String(err));
    assertStringIncludes(err.message, "--allow-write=" + folderForGrants);
    assert(!err.message.includes("is locked"), err.message);
    assertEquals(err.name, "NotAllowedError", err.message);
  },
});

Deno.test({
  name: "fs: estimate() without --allow-sys=statfs names the grant",
  permissions: {
    read: [folderForGrants],
    write: [folderForGrants],
    sys: false,
  },
  fn: async () => {
    const opfs = load({ dir: folderForGrants });
    const err = await assertRejects(() => opfs.storage.estimate());
    assert(err instanceof DOMException, String(err));
    assertStringIncludes(err.message, "--allow-sys=statfs");
  },
});

// Last in the file: the tests of a file run in order.
Deno.test("fs: cleanup of the grants folder", async () => {
  await Deno.remove(folderForGrants, { recursive: true });
});
