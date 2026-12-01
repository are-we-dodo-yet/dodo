// Copyright 2026 Brainwires. MIT license.
// deno-lint-ignore-file no-explicit-any

// The File System API over the shim, ported from the Denext-Deno fork's
// tests/unit/opfs_test.ts (the cases that apply to a shim; the fork's own
// come from thalora-web-browser 671a0f6eeb's tests.rs: round trip,
// NotFoundError, async iteration, recursive remove). Each test runs over a
// temporary origin folder of its own (`load({ dir })`), so none needs
// --location or a DENO_DIR.

import { assert, assertEquals } from "@std/assert";
import { load } from "../mod.ts";
import {
  assertRejectsDom,
  assertRejectsType,
  joinPath,
  names,
  readText,
  withDir,
  withOpfs,
  writeText,
} from "./helpers.ts";

Deno.test("opfs: the classes aren't constructible and inherit as the spec says", () => {
  const { classes, storage } = load({ storageKey: null });
  assert(storage instanceof classes.StorageManager);
  for (const name of Object.keys(classes)) {
    let thrown;
    try {
      new (classes as any)[name]();
    } catch (err) {
      thrown = err;
    }
    assert(thrown instanceof TypeError, `${name} is not constructible`);
  }
  assert(
    Object.prototype.isPrototypeOf.call(
      classes.FileSystemHandle.prototype,
      classes.FileSystemFileHandle.prototype,
    ),
  );
  assert(
    Object.prototype.isPrototypeOf.call(
      WritableStream.prototype,
      classes.FileSystemWritableFileStream.prototype,
    ),
  );
  // The main thread's StorageManager has persist() ([Exposed=Window]).
  assertEquals(typeof storage.persist, "function");
});

Deno.test("opfs: the root is a directory named ''", async () => {
  await withOpfs(async (opfs) => {
    const root = await opfs.storage.getDirectory();
    assertEquals(root.kind, "directory");
    assertEquals(root.name, "");
    assert(await root.isSameEntry(await opfs.storage.getDirectory()));
  });
});

// thalora: the round trip
Deno.test("opfs: round trip", async () => {
  await withDir(async (dir) => {
    const file = await dir.getFileHandle("hello.txt", { create: true });
    assertEquals(file.kind, "file");
    assertEquals(file.name, "hello.txt");
    assertEquals(await readText(file), "");
    await writeText(file, "hello, origin");
    const snapshot = await file.getFile();
    assertEquals(snapshot.name, "hello.txt");
    assertEquals(snapshot.size, 13);
    assertEquals(await snapshot.text(), "hello, origin");
    assert(snapshot.lastModified > 0);
    // the same file through a new handle
    const again = await dir.getFileHandle("hello.txt");
    assertEquals(await readText(again), "hello, origin");
    assert(await again.isSameEntry(file));
  });
});

// getFile() is a snapshot: a later write doesn't change it.
Deno.test("opfs: getFile() is a snapshot read into memory", async () => {
  await withDir(async (dir) => {
    const file = await dir.getFileHandle("snap", { create: true });
    await writeText(file, "before");
    const snapshot = await file.getFile();
    await writeText(file, "after, longer");
    assertEquals(await snapshot.text(), "before");
    assertEquals(await readText(file), "after, longer");
  });
});

// thalora: NotFoundError, and the other errors the spec names
Deno.test("opfs: errors", async () => {
  await withDir(async (dir) => {
    await assertRejectsDom(() => dir.getFileHandle("missing"), "NotFoundError");
    await assertRejectsDom(
      () => dir.getDirectoryHandle("missing"),
      "NotFoundError",
    );
    await assertRejectsDom(() => dir.removeEntry("missing"), "NotFoundError");
    await dir.getFileHandle("file", { create: true });
    await dir.getDirectoryHandle("folder", { create: true });
    await assertRejectsDom(
      () => dir.getDirectoryHandle("file"),
      "TypeMismatchError",
    );
    await assertRejectsDom(
      () => dir.getFileHandle("folder", { create: true }),
      "TypeMismatchError",
    );
    for (const name of ["", ".", "..", "a/b", "a\\b"]) {
      await assertRejectsType(() => dir.getFileHandle(name, { create: true }));
      await assertRejectsType(() => dir.removeEntry(name));
    }
    // 255 bytes on disk at most
    await dir.getFileHandle("a".repeat(255), { create: true });
    await assertRejectsType(() =>
      dir.getFileHandle("a".repeat(256), { create: true })
    );
    // an uppercase letter takes three bytes
    await assertRejectsType(() =>
      dir.getFileHandle("A".repeat(86), { create: true })
    );
  });
});

Deno.test("opfs: name encoding", () => {
  const { encodeName, decodeName } = load({ storageKey: null });
  const cases: [string, string][] = [
    ["a", "a"],
    ["file.txt", "file.txt"],
    ["snake_case-0", "snake_case-0"],
    ["File.TXT", "%46ile.%54%58%54"],
    ["é", "%C3%A9"],
    ["😺", "%F0%9F%98%BA"],
    ["100%", "100%25"],
    [".hidden", "%2Ehidden"],
    ["trailing.", "trailing%2E"],
    ["a b", "a%20b"],
    ["a:b", "a%3Ab"],
    // a leading U+FEFF is kept: env.ts decodes with ignoreBOM
    ["﻿bom", "%EF%BB%BFbom"],
    // Windows device names, in any case and with any extension
    ["con", "%63on"],
    ["con.txt", "%63on.txt"],
    ["CON", "%43%4F%4E"],
    ["nul", "%6Eul"],
    ["com1.log", "%63om1.log"],
    ["lpt9", "%6Cpt9"],
    ["console", "console"],
    ["%63on", "%2563on"],
  ];
  for (const [name, encoded] of cases) {
    assertEquals(encodeName(name), encoded, name);
    assertEquals(decodeName(encoded), name, encoded);
  }
  // names that aren't the canonical encoding of one
  for (const encoded of ["%61", "%2e", "%4a", "A", "con", "a%", "%ZZ", "é"]) {
    assertEquals(decodeName(encoded), null, encoded);
  }
});

// The encoding round trips through the folder: the files on disk have the
// encoded names.
Deno.test("opfs: names on disk", async () => {
  await withOpfs(async (opfs, folder) => {
    const root = await opfs.storage.getDirectory();
    const tricky = [
      "Readme.MD",
      "Ünïcödé",
      "100%",
      ".env",
      "con",
      "CON",
      "trailing.",
    ];
    for (const name of tricky) {
      await root.getFileHandle(name, { create: true });
    }
    const onDisk =
      (await Array.fromAsync(Deno.readDir(joinPath(folder, "root"))))
        .map((entry) => entry.name)
        .sort();
    assertEquals(onDisk, tricky.map((name) => opfs.encodeName(name)).sort());
    for (const name of onDisk) {
      assert(/^[a-z0-9._%A-F-]+$/.test(name), name);
      assert(!name.startsWith(".") && !name.endsWith("."), name);
    }
    assertEquals(await names(root), [...tricky].sort());
    // a file put there by something else, not an encoding: not listed
    await Deno.writeTextFile(joinPath(folder, "root", "Stray"), "");
    assertEquals(await names(root), [...tricky].sort());
  });
});

// thalora: async iteration, a snapshot taken when the iterator is made
Deno.test("opfs: iteration", async () => {
  await withDir(async (dir, opfs) => {
    const { FileSystemDirectoryHandle, FileSystemFileHandle } = opfs.classes;
    await dir.getFileHandle("b.txt", { create: true });
    await dir.getDirectoryHandle("a", { create: true });
    const keys = [];
    for await (const key of dir.keys()) keys.push(key);
    assertEquals(keys.sort(), ["a", "b.txt"]);
    const values = [];
    for await (const value of dir.values()) values.push(value);
    assertEquals(
      values.map((value: any) => `${value.kind}:${value.name}`).sort(),
      ["directory:a", "file:b.txt"],
    );
    for await (const [name, handle] of dir.entries()) {
      assertEquals(handle.name, name);
      assert(
        handle instanceof
          (name === "a" ? FileSystemDirectoryHandle : FileSystemFileHandle),
      );
    }
    assert(
      FileSystemDirectoryHandle.prototype[Symbol.asyncIterator] ===
        FileSystemDirectoryHandle.prototype.entries,
    );
    // the snapshot: an entry made after the iterator isn't in it
    const iterator = dir.keys();
    const first = await iterator.next();
    await dir.getFileHandle("c.txt", { create: true });
    const rest = [first.value];
    for (let next = await iterator.next(); !next.done;) {
      rest.push(next.value);
      next = await iterator.next();
    }
    assertEquals(rest.sort(), ["a", "b.txt"]);
    assertEquals(
      Object.prototype.toString.call(iterator),
      "[object FileSystemDirectoryHandle AsyncIterator]",
    );
  });
});

Deno.test("opfs: resolve() and isSameEntry()", async () => {
  await withDir(async (dir) => {
    const sub = await dir.getDirectoryHandle("Sub 😊", { create: true });
    const file = await sub.getFileHandle("f", { create: true });
    assertEquals(await dir.resolve(file), ["Sub 😊", "f"]);
    assertEquals(await dir.resolve(dir), []);
    assertEquals(await sub.resolve(dir), null);
    assert(!(await file.isSameEntry(sub)));
    assert(await sub.isSameEntry(await dir.getDirectoryHandle("Sub 😊")));
  });
});

// thalora: recursive remove
Deno.test("opfs: remove", async () => {
  await withDir(async (dir) => {
    const sub = await dir.getDirectoryHandle("sub", { create: true });
    await writeText(await sub.getFileHandle("f", { create: true }), "x");
    await sub.getDirectoryHandle("deeper", { create: true });
    await assertRejectsDom(
      () => dir.removeEntry("sub"),
      "InvalidModificationError",
    );
    await dir.removeEntry("sub", { recursive: true });
    assertEquals(await names(dir), []);
    const file = await dir.getFileHandle("g", { create: true });
    await file.remove();
    assertEquals(await names(dir), []);
    await assertRejectsDom(() => file.remove(), "NotFoundError");
    await assertRejectsDom(() => file.getFile(), "NotFoundError");
  });
});

Deno.test("opfs: removing the root empties it", async () => {
  await withOpfs(async (opfs) => {
    const root = await opfs.storage.getDirectory();
    await writeText(await root.getFileHandle("a", { create: true }), "x");
    await root.getDirectoryHandle("b", { create: true });
    await root.remove({ recursive: true });
    assertEquals(await names(root), []);
    assertEquals(root.name, "");
  });
});

Deno.test("opfs: move", async () => {
  await withDir(async (dir) => {
    const file = await dir.getFileHandle("before", { create: true });
    await writeText(file, "moved");
    await file.move("after");
    assertEquals(file.name, "after");
    assertEquals(await names(dir), ["after"]);
    const sub = await dir.getDirectoryHandle("sub", { create: true });
    await file.move(sub, "Renamed");
    assertEquals(await names(sub), ["Renamed"]);
    assertEquals(await readText(file), "moved");
    assertEquals(await dir.resolve(file), ["sub", "Renamed"]);
    // a directory moves with its contents, not into itself
    await sub.move("sub2");
    assertEquals(await readText(await sub.getFileHandle("Renamed")), "moved");
    const inner = await sub.getDirectoryHandle("inner", { create: true });
    await assertRejectsDom(() => sub.move(inner), "InvalidModificationError");
  });
});

// The writes go to a scratch file in `swap/` and replace the file on
// close(); abort() and a failed write leave the file as it was.
Deno.test("opfs: a writable commits on close() and leaves nothing on abort()", async () => {
  await withOpfs(async (opfs, folder) => {
    const root = await opfs.storage.getDirectory();
    const file = await root.getFileHandle("data", { create: true });
    await writeText(file, "original");
    const swapFiles = async () =>
      (await Array.fromAsync(Deno.readDir(joinPath(folder, "swap")))).length;

    const writable = await file.createWritable({ keepExistingData: true });
    assertEquals(await swapFiles(), 1);
    await writable.write({ type: "write", position: 8, data: "+more" });
    await writable.seek(0);
    await writable.write("O");
    assertEquals(await readText(file), "original");
    await writable.close();
    assertEquals(await readText(file), "Original+more");
    assertEquals(await swapFiles(), 0);

    const aborted = await file.createWritable();
    await aborted.write("gone");
    await aborted.truncate(2);
    await aborted.abort();
    assertEquals(await readText(file), "Original+more");
    assertEquals(await swapFiles(), 0);

    const failing = await file.createWritable();
    await failing.write("x");
    await assertRejectsDom(
      () => failing.write({ type: "seek" } as any),
      "SyntaxError",
    );
    await assertRejectsType(() => failing.close());
    assertEquals(await readText(file), "Original+more");
    assertEquals(await swapFiles(), 0);

    // the scratch file is never listed
    assertEquals(await names(root), ["data"]);
  });
});

// A scratch file left by a process that ended with a writable open is
// removed by the next getDirectory() of a new instance.
Deno.test("opfs: getDirectory() sweeps scratch files nobody holds", async () => {
  await withOpfs(async (_opfs, folder) => {
    await Deno.mkdir(joinPath(folder, "swap"), { recursive: true });
    const stale = joinPath(folder, "swap", crypto.randomUUID());
    await Deno.writeTextFile(stale, "left behind");
    await load({ dir: folder }).storage.getDirectory();
    assertEquals(
      (await Array.fromAsync(Deno.readDir(joinPath(folder, "swap")))).length,
      0,
    );
  });
});

Deno.test("opfs: writable chunks", async () => {
  await withDir(async (dir) => {
    const file = await dir.getFileHandle("chunks", { create: true });
    const writable = await file.createWritable();
    await writable.write("ab");
    await writable.write(new Uint8Array([0x63, 0x64]));
    await writable.write(new Uint8Array([0x65, 0x66]).buffer);
    await writable.write(new DataView(new Uint8Array([0x67]).buffer));
    await writable.write(new Blob(["h"]));
    await writable.write({ type: "write", position: 10, data: "z" });
    await writable.write({ type: "truncate", size: 12 });
    await writable.close();
    assertEquals(await readText(file), "abcdefgh\0\0z\0");
  });
});

Deno.test("opfs: no storage key", async () => {
  const opfs = load({ storageKey: null });
  await assertRejectsDom(() => opfs.storage.getDirectory(), "SecurityError");
  await assertRejectsType(() => opfs.storage.estimate());
  await assertRejectsType(() => opfs.storage.persisted());
});

Deno.test("opfs: estimate(), persist() and persisted()", async () => {
  await withDir(async (dir, opfs) => {
    const before = await opfs.storage.estimate();
    assertEquals(typeof before.usage, "number");
    assertEquals(typeof before.quota, "number");
    assert(before.quota >= before.usage);
    const file = await dir.getFileHandle("big", { create: true });
    const writable = await file.createWritable();
    await writable.write(new Uint8Array(256 * 1024));
    await writable.close();
    const after = await opfs.storage.estimate();
    assert(after.usage >= before.usage + 256 * 1024, `${after.usage}`);
    assert(after.quota >= after.usage);
    assertEquals(await opfs.storage.persisted(), true);
    assertEquals(await opfs.storage.persist(), true);
  });
});

Deno.test("opfs: quotaCap bounds the quota", async () => {
  const folder = await Deno.makeTempDir({ prefix: "opfs-shim-" });
  try {
    const opfs = load({ dir: folder, quotaCap: 1000 });
    assertEquals((await opfs.storage.estimate()).quota, 1000);
  } finally {
    await Deno.remove(folder, { recursive: true });
  }
});

// A handle is not serializable through a shim: structuredClone() doesn't
// give a handle back (README "Limits").
Deno.test("opfs: handles don't survive structuredClone()", async () => {
  await withDir(async (dir, opfs) => {
    const file = await dir.getFileHandle("f", { create: true });
    let clone: unknown;
    try {
      clone = structuredClone(file);
    } catch (err) {
      assert(err instanceof DOMException, String(err));
      return;
    }
    assert(!(clone instanceof opfs.classes.FileSystemHandle));
  });
});
