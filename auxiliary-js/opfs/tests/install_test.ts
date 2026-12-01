// Copyright 2026 Brainwires. MIT license.
// deno-lint-ignore-file no-explicit-any

// install(): the globals and navigator.storage where they are missing,
// removed again by dispose(); and a worker, which installs the shim itself.

import { assert, assertEquals } from "@std/assert";
import { GLOBAL_NAMES, install } from "../mod.ts";
import { readText, withOpfs, writeText } from "./helpers.ts";

Deno.test("install: defines what is missing, and dispose() removes it", async () => {
  await withOpfs(async (_opfs, folder) => {
    const g = globalThis as any;
    const before = new Map(
      GLOBAL_NAMES.map((name) => [
        name,
        Object.getOwnPropertyDescriptor(g, name),
      ]),
    );
    const hadStorage = "storage" in navigator;
    const opfs = install({ dir: folder });
    try {
      for (const name of GLOBAL_NAMES) {
        if (before.get(name) === undefined) {
          assert(opfs.installed.includes(name), name);
          assertEquals(g[name], opfs.classes[name]);
          // non-enumerable, as the runtime's globals
          assertEquals(
            Object.getOwnPropertyDescriptor(g, name)?.enumerable,
            false,
          );
        } else {
          assert(!opfs.installed.includes(name), name);
        }
      }
      if (!hadStorage) {
        assert(opfs.installed.includes("navigator.storage"));
        assert(g.navigator.storage === opfs.storage);
        assert(g.navigator.storage === g.navigator.storage);
        const root = await g.navigator.storage.getDirectory();
        const file = await root.getFileHandle("f", { create: true });
        await writeText(file, "installed");
        assertEquals(await readText(file), "installed");
        assert(root instanceof opfs.classes.FileSystemDirectoryHandle);
      }
      // installing again leaves the first one's globals alone...
      const second = install({ dir: folder });
      assertEquals(second.installed, []);
      second.dispose();
      // ...unless asked to replace them
      const replacing = install({ dir: folder, replace: true });
      assertEquals(
        [...replacing.installed].sort(),
        [...GLOBAL_NAMES, "navigator.storage"].sort(),
      );
      assert(g.navigator.storage === replacing.storage);
      replacing.dispose();
      assert(g.navigator.storage === opfs.storage || hadStorage);
    } finally {
      opfs.dispose();
    }
    for (const name of GLOBAL_NAMES) {
      assertEquals(Object.getOwnPropertyDescriptor(g, name), before.get(name));
    }
    assertEquals("storage" in navigator, hadStorage);
  });
});

// Each worker calls getDirectory() itself; a worker has no storage key of
// its own, so it is given the folder. Its StorageManager has no persist().
Deno.test("install: a worker installs the shim over the folder it is given", async () => {
  await withOpfs(async (opfs, folder) => {
    const root = await opfs.storage.getDirectory();
    await writeText(
      await root.getFileHandle("from-main", { create: true }),
      "hello from the main thread",
    );
    const worker = new Worker(
      new URL("./fixtures/worker.ts", import.meta.url),
      { type: "module" },
    );
    const result = await new Promise<any>((resolve, reject) => {
      worker.onmessage = (event) => resolve(event.data);
      worker.onerror = (event) => {
        event.preventDefault();
        reject(new Error(event.message));
      };
      worker.postMessage({ dir: folder });
    });
    worker.terminate();
    assertEquals(result.withoutKey, "SecurityError");
    assert(result.installed.includes("navigator.storage"));
    assertEquals(result.hasPersist, "undefined");
    assertEquals(result.text, "hello from the main thread");
    assertEquals(
      await readText(await root.getFileHandle("from-worker")),
      "hello from the worker",
    );
  });
});
