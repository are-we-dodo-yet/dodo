// Copyright 2026 Brainwires. MIT license.

// origin.ts: the origin folder is the fork's,
// `<DENO_DIR>/location_data/opfs/<SHA-256 hex of the storage key>`
// (cli/lib/worker.rs `get_opfs_dir_for_key`), the key being --location's
// origin, else the main module; OPFS_DIR or `dir` names another, and
// environment variables count only when granted.

import { assert, assertEquals, assertStringIncludes } from "@std/assert";
import {
  defaultStorageKey,
  opfsDirForKey,
  resolveOrigin,
  storageKeyHash,
} from "../origin.ts";
import {
  fixture,
  folderGrants,
  joinPath,
  runChild,
  sha256Hex,
} from "./helpers.ts";

Deno.test("origin: the key's hash is the fork's checksum::gen", async () => {
  // cli/lib/util/checksum.rs' test vector
  assertEquals(
    await storageKeyHash("hello world"),
    "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
  );
  assertEquals(
    await opfsDirForKey("/deno", "http://127.0.0.1:4545"),
    joinPath(
      "/deno",
      "location_data",
      "opfs",
      await sha256Hex("http://127.0.0.1:4545"),
    ),
  );
});

Deno.test("origin: options decide first", async () => {
  const dir = resolveOrigin({ dir: "/some/folder" });
  assertEquals(dir.available, true);
  assertEquals(dir.source, "option:dir");
  assertEquals(await dir.folder(), "/some/folder");

  const keyed = resolveOrigin({
    storageKey: "https://b.example:8443",
    denoDir: "/deno",
  });
  assertEquals(keyed.source, "option:storageKey");
  assertEquals(keyed.storageKey, "https://b.example:8443");
  assertEquals(
    await keyed.folder(),
    await opfsDirForKey("/deno", "https://b.example:8443"),
  );

  const none = resolveOrigin({ storageKey: null });
  assertEquals(none.available, false);
  assertEquals(none.source, "none");
});

Deno.test("origin: the default storage key", () => {
  // --location: its origin
  assertEquals(
    defaultStorageKey({ location: { origin: "http://a.example" } }),
    { key: "http://a.example", source: "location" },
  );
  // an opaque origin: none, as the fork decides
  assertEquals(
    defaultStorageKey({ location: { origin: "null" } }).key,
    null,
  );
  // no --location (reading `location` throws): the main module
  const noLocation = Object.defineProperty({}, "location", {
    get() {
      throw new ReferenceError('Access to "location"');
    },
  });
  assertEquals(defaultStorageKey(noLocation), {
    key: Deno.mainModule,
    source: "mainModule",
  });
  // a worker: none of its own
  class WorkerGlobalScope {}
  const worker = Object.assign(Object.create(WorkerGlobalScope.prototype), {
    WorkerGlobalScope,
    location: { origin: "http://a.example" },
  });
  const inWorker = defaultStorageKey(worker);
  assertEquals(inWorker.key, null);
  assertStringIncludes(inWorker.reason ?? "", "worker");
});

Deno.test("origin: --location and DENO_DIR in a process", async () => {
  const denoDir = await Deno.makeTempDir({ prefix: "opfs-denodir-" });
  try {
    const { success, stdout, stderr } = await runChild("origin_child.ts", {
      flags: ["--location=http://a.example/sub/", "--allow-env=DENO_DIR"],
      env: { DENO_DIR: denoDir },
    });
    assert(success, stderr);
    const result = JSON.parse(stdout);
    assertEquals(result.source, "location");
    assertEquals(result.storageKey, "http://a.example");
    assertEquals(
      result.folder,
      await opfsDirForKey(denoDir, "http://a.example"),
    );
  } finally {
    await Deno.remove(denoDir, { recursive: true });
  }
});

Deno.test("origin: the main module, without --location", async () => {
  const denoDir = await Deno.makeTempDir({ prefix: "opfs-denodir-" });
  try {
    const { success, stdout, stderr } = await runChild("origin_child.ts", {
      flags: ["--allow-env=DENO_DIR"],
      env: { DENO_DIR: denoDir },
    });
    assert(success, stderr);
    const result = JSON.parse(stdout);
    assertEquals(result.source, "mainModule");
    assertEquals(result.storageKey, fixture("origin_child.ts"));
    assertEquals(
      result.folder,
      await opfsDirForKey(denoDir, fixture("origin_child.ts")),
    );
  } finally {
    await Deno.remove(denoDir, { recursive: true });
  }
});

Deno.test("origin: OPFS_DIR counts only when granted", async () => {
  const granted = await runChild("origin_child.ts", {
    flags: ["--allow-env=OPFS_DIR"],
    env: { OPFS_DIR: "/elsewhere/opfs" },
  });
  assert(granted.success, granted.stderr);
  assertEquals(JSON.parse(granted.stdout).source, "env:OPFS_DIR");
  assertEquals(JSON.parse(granted.stdout).folder, "/elsewhere/opfs");

  // not granted: ignored (never a prompt), and with no DENO_DIR or HOME
  // grant either, the folder can't be found: an error that says so
  const ungranted = await runChild("origin_child.ts", {
    env: { OPFS_DIR: "/elsewhere/opfs" },
  });
  assert(ungranted.success, ungranted.stderr);
  const result = JSON.parse(ungranted.stdout);
  assertEquals(result.source, "mainModule");
  assertEquals(result.folder, null);
  assertStringIncludes(result.error, "NotCapable");
  assertStringIncludes(result.error, "--allow-env=DENO_DIR");
});

// Two origins (two --location values) have two folders, and a new process
// of an origin finds what an earlier one wrote (thalora: persistence). The
// fork's opfsOriginsAreIsolated, through auto.ts.
Deno.test("origin: two origins are isolated, and persist across processes", async () => {
  const denoDir = await Deno.makeTempDir({ prefix: "opfs-denodir-" });
  try {
    const env = { DENO_DIR: denoDir };
    const flags = ["--allow-env=DENO_DIR,OPFS_DIR", ...folderGrants(denoDir)];
    const a = "http://a.example/";
    const b = "https://b.example:8443/";
    for (const location of [a, b]) {
      const { success, stderr } = await runChild("origin_opfs_child.ts", {
        flags: [`--location=${location}`, ...flags],
        env,
        args: ["write"],
      });
      assert(success, stderr);
    }
    for (const location of [a, b]) {
      const { success, stdout, stderr } = await runChild(
        "origin_opfs_child.ts",
        { flags: [`--location=${location}`, ...flags], env, args: ["list"] },
      );
      assert(success, stderr);
      assertEquals(JSON.parse(stdout), [`who=${new URL(location).origin}`]);
    }
    // the fork's folders: a tree either runtime wrote reads the same in
    // the other
    for (const location of [a, b]) {
      const folder = await opfsDirForKey(denoDir, new URL(location).origin);
      assert((await Deno.lstat(joinPath(folder, "root", "who"))).isFile);
    }
  } finally {
    await Deno.remove(denoDir, { recursive: true });
  }
});

// The grants are the program's: without --allow-read of the folder the
// child gets an error naming it.
Deno.test("origin: a process without the folder grants is told which", async () => {
  const denoDir = await Deno.makeTempDir({ prefix: "opfs-denodir-" });
  try {
    const { success, stderr } = await runChild("origin_opfs_child.ts", {
      flags: [
        "--location=http://a.example/",
        "--allow-env=DENO_DIR,OPFS_DIR",
        `--allow-write=${denoDir}`,
      ],
      env: { DENO_DIR: denoDir },
      args: ["write"],
    });
    assert(!success, "the write needs --allow-read of the folder");
    assertStringIncludes(stderr, "--allow-read=");
    assert(!stderr.includes("is locked"), stderr);
  } finally {
    await Deno.remove(denoDir, { recursive: true });
  }
});
