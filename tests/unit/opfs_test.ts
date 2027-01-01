// Copyright 2018-2026 the Deno authors. MIT license.
// deno-lint-ignore-file no-explicit-any

// The Origin Private File System (`ext/opfs`):
// `navigator.storage` and the File System handles. The unit tests run with
// `--location=http://127.0.0.1:4545/` (tests/unit/mod.rs), so this file's
// tests share that origin's folder; each works in a folder of its own.

import { join } from "@std/path";
import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "./test_util.ts";

const LOCATION = "http://127.0.0.1:4545/";

function uniqueName(prefix: string): string {
  return `${prefix}-${crypto.randomUUID()}`;
}

async function assertRejectsDom(
  fn: () => Promise<unknown>,
  name: string,
): Promise<void> {
  const err = await assertRejects(fn);
  assert(err instanceof DOMException, `expected a DOMException, got ${err}`);
  assertEquals(err.name, name);
}

async function assertRejectsType(fn: () => Promise<unknown>): Promise<void> {
  const err = await assertRejects(fn);
  assert(err instanceof TypeError, `expected a TypeError, got ${err}`);
}

async function withDir(
  fn: (dir: FileSystemDirectoryHandle) => Promise<void>,
): Promise<void> {
  const root = await navigator.storage.getDirectory();
  const name = uniqueName("t");
  const dir = await root.getDirectoryHandle(name, { create: true });
  try {
    await fn(dir);
  } finally {
    await root.removeEntry(name, { recursive: true });
  }
}

async function writeText(handle: FileSystemFileHandle, text: string) {
  const writable = await handle.createWritable();
  await writable.write(text);
  await writable.close();
}

async function readText(handle: FileSystemFileHandle): Promise<string> {
  return await (await handle.getFile()).text();
}

async function names(dir: FileSystemDirectoryHandle): Promise<string[]> {
  const out = [];
  for await (const [name, handle] of dir) {
    out.push(handle.kind === "directory" ? `${name}/` : name);
  }
  return out.sort();
}

// The internal hooks of ext/opfs's 00_frontend.js, set once it has loaded.
function internals(): any {
  void navigator.storage;
  return (Deno as any)[(Deno as any).internal];
}

// The factory over the public `Deno.*` file APIs, rooted at `dir`, so tests
// can inspect on-disk layout in a temporary directory.
function denoFs(dir: string, available = true) {
  const path = (rel: string) => join(dir, ...rel.split("/"));
  return {
    available: () => available,
    mkdir: (rel: string, options: Deno.MkdirOptions) =>
      Deno.mkdir(path(rel), options),
    readDir: (rel: string) => Array.fromAsync(Deno.readDir(path(rel))),
    lstat: (rel: string) => Deno.lstat(path(rel)),
    remove: (rel: string, options: Deno.RemoveOptions) =>
      Deno.remove(path(rel), options),
    rename: (from: string, to: string) => Deno.rename(path(from), path(to)),
    open: (rel: string, options: Deno.OpenOptions) =>
      Deno.open(path(rel), options),
    estimate: () => Promise.resolve({ usage: 0, available: 1 << 30 }),
  };
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

// `<DENO_DIR>/location_data/opfs/<hash of the origin>` for `location`.
async function originFolder(
  location: string,
  denoDir?: string,
): Promise<string> {
  if (denoDir === undefined) {
    const { stdout } = await new Deno.Command(Deno.execPath(), {
      args: ["info", "--json"],
      stdout: "piped",
      stderr: "null",
    }).output();
    denoDir = JSON.parse(new TextDecoder().decode(stdout)).denoDir as string;
  }
  return join(
    denoDir,
    "location_data",
    "opfs",
    await sha256Hex(new URL(location).origin),
  );
}

// Runs `code` in a new process with no permission flags and `--no-prompt`.
async function runChild(
  code: string,
  options: {
    location?: string;
    args?: string[];
    env?: Record<string, string>;
  } = {},
): Promise<{ success: boolean; stdout: string; stderr: string }> {
  const file = await Deno.makeTempFile({ suffix: ".ts" });
  try {
    await Deno.writeTextFile(file, code);
    const { success, stdout, stderr } = await new Deno.Command(
      Deno.execPath(),
      {
        args: [
          "run",
          "--no-prompt",
          "--no-lock",
          "--no-config",
          ...(options.location ? [`--location=${options.location}`] : []),
          file,
          ...(options.args ?? []),
        ],
        env: options.env,
        stdout: "piped",
        stderr: "piped",
      },
    ).output();
    const decoder = new TextDecoder();
    return {
      success,
      stdout: decoder.decode(stdout),
      stderr: decoder.decode(stderr),
    };
  } finally {
    await Deno.remove(file);
  }
}

Deno.test(function opfsGlobals() {
  assert(navigator.storage instanceof StorageManager);
  assert(navigator.storage === navigator.storage);
  for (
    const ctor of [
      StorageManager,
      FileSystemHandle,
      FileSystemFileHandle,
      FileSystemDirectoryHandle,
      FileSystemWritableFileStream,
    ] as any[]
  ) {
    let thrown;
    try {
      new ctor();
    } catch (err) {
      thrown = err;
    }
    assert(thrown instanceof TypeError, `${ctor.name} is not constructible`);
  }
  assert(
    Object.prototype.isPrototypeOf.call(
      FileSystemHandle.prototype,
      FileSystemFileHandle.prototype,
    ),
  );
  assert(
    Object.prototype.isPrototypeOf.call(
      WritableStream.prototype,
      FileSystemWritableFileStream.prototype,
    ),
  );
  assertEquals(typeof (navigator.storage as any).persist, "function");
});

Deno.test(async function opfsRootIsADirectoryNamedEmpty() {
  const root = await navigator.storage.getDirectory();
  assertEquals(root.kind, "directory");
  assertEquals(root.name, "");
  assert(await root.isSameEntry(await navigator.storage.getDirectory()));
});

// Round trip
Deno.test(async function opfsRoundTrip() {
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

// NotFoundError, and the other errors the spec names
Deno.test(async function opfsErrors() {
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

Deno.test(function opfsNameEncoding() {
  const { encodeName, decodeName } = internals().opfsWithFs(denoFs("."));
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

// The encoding round trips through the folder: a `Deno.*`-backed `fs`
// sees the encoded names on disk.
Deno.test(async function opfsNamesOnDisk() {
  const tmp = await Deno.makeTempDir();
  try {
    const opfs = internals().opfsWithFs(denoFs(tmp));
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
    const onDisk = (await Array.fromAsync(Deno.readDir(join(tmp, "root"))))
      .map((entry) => entry.name)
      .sort();
    assertEquals(
      onDisk,
      tricky.map((name) => opfs.encodeName(name)).sort(),
    );
    for (const name of onDisk) {
      assert(/^[a-z0-9._%A-F-]+$/.test(name), name);
      assert(!name.startsWith(".") && !name.endsWith("."), name);
    }
    assertEquals(await names(root), [...tricky].sort());
    // a file put there by something else, not an encoding: not listed
    await Deno.writeTextFile(join(tmp, "root", "Stray"), "");
    assertEquals(await names(root), [...tricky].sort());
  } finally {
    await Deno.remove(tmp, { recursive: true });
  }
});

// Async iteration, a snapshot taken when the iterator is made
Deno.test(async function opfsIteration() {
  await withDir(async (dir) => {
    await dir.getFileHandle("b.txt", { create: true });
    await dir.getDirectoryHandle("a", { create: true });
    const keys = [];
    for await (const key of dir.keys()) keys.push(key);
    assertEquals(keys.sort(), ["a", "b.txt"]);
    const values = [];
    for await (const value of dir.values()) values.push(value);
    assertEquals(
      values.map((value) => `${value.kind}:${value.name}`).sort(),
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

Deno.test(async function opfsResolveAndIsSameEntry() {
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

// Recursive remove
Deno.test(async function opfsRemove() {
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

Deno.test(async function opfsMove() {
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
    await assertRejectsDom(
      () => sub.move(inner),
      "InvalidModificationError",
    );
  });
});

// The writes go to a scratch file in `swap/` and replace the file on
// close(); abort() and a failed write leave the file as it was.
Deno.test(async function opfsWritableCommitAndAbort() {
  const tmp = await Deno.makeTempDir();
  try {
    const opfs = internals().opfsWithFs(denoFs(tmp));
    const root = await opfs.storage.getDirectory();
    const file = await root.getFileHandle("data", { create: true });
    await writeText(file, "original");
    const swapFiles = async () =>
      (await Array.fromAsync(Deno.readDir(join(tmp, "swap")))).length;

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
  } finally {
    await Deno.remove(tmp, { recursive: true });
  }
});

Deno.test(async function opfsWritableChunks() {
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

// Locks between two handles of one process: a writable takes a shared lock
// ("siloed"), or an exclusive one ("exclusive", tentative); a conflict is
// NoModificationAllowedError, and so is removing or moving a locked file.
Deno.test(async function opfsLocksBetweenHandles() {
  await withDir(async (dir) => {
    const a = await dir.getFileHandle("locked", { create: true });
    const b = await dir.getFileHandle("locked");
    const shared1 = await a.createWritable();
    const shared2 = await b.createWritable();
    await assertRejectsDom(
      () => b.createWritable({ mode: "exclusive" } as any),
      "NoModificationAllowedError",
    );
    await assertRejectsDom(
      () => dir.removeEntry("locked"),
      "NoModificationAllowedError",
    );
    await assertRejectsDom(() => a.move("other"), "NoModificationAllowedError");
    await shared1.close();
    await shared2.close();
    const exclusive = await a.createWritable({ mode: "exclusive" } as any);
    await assertRejectsDom(
      () => b.createWritable(),
      "NoModificationAllowedError",
    );
    await exclusive.close();
    await dir.removeEntry("locked");
  });
});

// A lock is checked before whether a directory is empty (the spec's order):
// removing a directory that holds a file with an open writable, without
// `recursive`, is NoModificationAllowedError (WPT removeEntry).
Deno.test(async function opfsRemoveEntryChecksLocksBeforeEmptiness() {
  await withDir(async (dir) => {
    const sub = await dir.getDirectoryHandle("sub", { create: true });
    const file = await sub.getFileHandle("f", { create: true });
    const writable = await file.createWritable();
    await assertRejectsDom(
      () => dir.removeEntry("sub"),
      "NoModificationAllowedError",
    );
    await writable.close();
    await assertRejectsDom(
      () => dir.removeEntry("sub"),
      "InvalidModificationError",
    );
  });
});

// An ongoing move or remove holds its entry's lock from the moment it is
// called: a createWritable() made while it is in flight fails at once, and
// one made after it finished works (WPT cross-primitive-locking). Two calls
// made in a row are decided in that order.
Deno.test(async function opfsOngoingMoveAndRemoveHoldTheirLocks() {
  await withDir(async (dir) => {
    for (const mode of ["siloed", "exclusive"]) {
      const moved = await dir.getFileHandle("m", { create: true });
      const moving = moved.move("moved");
      await assertRejectsDom(
        () => moved.createWritable({ mode } as any),
        "NoModificationAllowedError",
      );
      await moving;
      await (await moved.createWritable({ mode } as any)).close();

      const removed = await dir.getFileHandle("r", { create: true });
      const removing = removed.remove();
      await assertRejectsDom(
        () => removed.createWritable({ mode } as any),
        "NoModificationAllowedError",
      );
      await removing;
      const again = await dir.getFileHandle("r", { create: true });
      await (await again.createWritable({ mode } as any)).close();

      await dir.removeEntry("moved");
      await dir.removeEntry("r");
    }
    const file = await dir.getFileHandle("o", { create: true });
    const first = file.createWritable({ mode: "exclusive" } as any);
    await assertRejectsDom(
      () => file.createWritable(),
      "NoModificationAllowedError",
    );
    await (await first).close();
    const shared = file.createWritable();
    await assertRejectsDom(
      () => dir.removeEntry("o"),
      "NoModificationAllowedError",
    );
    await (await shared).close();
  });
});

// Locks between two processes of the origin: the OS's.
Deno.test(async function opfsLocksBetweenProcesses() {
  await withDir(async (dir) => {
    const file = await dir.getFileHandle("cross", { create: true });
    const script = await Deno.makeTempFile({ suffix: ".ts" });
    await Deno.writeTextFile(
      script,
      `
      const root = await navigator.storage.getDirectory();
      const dir = await root.getDirectoryHandle(Deno.args[0]);
      const file = await dir.getFileHandle("cross");
      const writable = await file.createWritable({ mode: "exclusive" });
      console.log("locked");
      await Deno.stdin.read(new Uint8Array(1));
      await writable.write("from the child");
      await writable.close();
      `,
    );
    const child = new Deno.Command(Deno.execPath(), {
      args: [
        "run",
        "--no-prompt",
        "--no-lock",
        "--no-config",
        `--location=${LOCATION}`,
        script,
        dir.name,
      ],
      stdin: "piped",
      stdout: "piped",
      stderr: "piped",
    }).spawn();
    // read as it comes, so a failure can say what the child printed
    const stderr = new Response(child.stderr).text();
    try {
      const reader = child.stdout.pipeThrough(new TextDecoderStream())
        .getReader();
      let out = "";
      while (!out.includes("locked")) {
        const { value, done } = await reader.read();
        if (done) {
          throw new Error(
            `the child ended (${
              (await child.status).code
            }): stdout: ${out}\nstderr: ${await stderr}`,
          );
        }
        out += value;
      }
      await assertRejectsDom(
        () => file.createWritable(),
        "NoModificationAllowedError",
      );
      await assertRejectsDom(
        () => dir.removeEntry("cross"),
        "NoModificationAllowedError",
      );
      const writer = child.stdin.getWriter();
      await writer.write(new Uint8Array([10]));
      await writer.close();
      // child.stdout stays locked by pipeThrough; cancelling the reader
      // cancels the pipe and with it child.stdout
      await reader.cancel();
      const status = await child.status;
      assert(status.success, `the child failed: ${await stderr}`);
      assertEquals(await readText(file), "from the child");
      const writable = await file.createWritable({ mode: "exclusive" } as any);
      await writable.close();
    } finally {
      try {
        child.kill();
      } catch {
        // ended
      }
      await stderr;
      await Deno.remove(script);
    }
  });
});

Deno.test(async function opfsNoStorageKey() {
  const opfs = internals().opfsWithFs(denoFs(".", false));
  await assertRejectsDom(() => opfs.storage.getDirectory(), "SecurityError");
  await assertRejectsType(() => opfs.storage.estimate());
});

Deno.test(async function opfsEstimate() {
  const before = await navigator.storage.estimate();
  assertEquals(typeof before.usage, "number");
  assertEquals(typeof before.quota, "number");
  assert(before.quota! >= before.usage!);
  await withDir(async (dir) => {
    const file = await dir.getFileHandle("big", { create: true });
    const writable = await file.createWritable();
    await writable.write(new Uint8Array(256 * 1024));
    await writable.close();
    const after = await navigator.storage.estimate();
    assert(after.usage! >= before.usage! + 256 * 1024, `${after.usage}`);
  });
  assertEquals(await navigator.storage.persisted(), true);
  assertEquals(await (navigator.storage as any).persist(), true);
});

// Needs no permission: the folder is the runtime's, as localStorage's is.
Deno.test(
  { permissions: "none" },
  async function opfsWithoutPermissions() {
    await withDir(async (dir) => {
      const file = await dir.getFileHandle("p", { create: true });
      await writeText(file, "no grant");
      assertEquals(await readText(file), "no grant");
    });
  },
);

// Its own file APIs still need their grants for the same folder.
Deno.test(async function opfsFolderStaysClosedToDenoApis() {
  const folder = await originFolder(LOCATION);
  const { success, stdout, stderr } = await runChild(
    `
    const root = await navigator.storage.getDirectory();
    const file = await root.getFileHandle(Deno.args[1], { create: true });
    const writable = await file.createWritable();
    await writable.write("secret");
    await writable.close();
    let refused = "none";
    try {
      await Deno.readTextFile(Deno.args[0] + "/root/" + Deno.args[1]);
    } catch (err) {
      refused = err.name;
    }
    await root.removeEntry(Deno.args[1]);
    console.log(refused);
    `,
    { location: LOCATION, args: [folder, "deno-apis.txt"] },
  );
  assert(success, stderr);
  assert(
    ["NotCapable", "PermissionDenied"].includes(stdout.trim()),
    stdout,
  );
});

// Two origins (two --location values) have two folders, and a new process
// of an origin finds what an earlier one wrote (persistence).
Deno.test(async function opfsOriginsAreIsolated() {
  const denoDir = await Deno.makeTempDir();
  try {
    const env = { DENO_DIR: denoDir };
    const write = `
      const root = await navigator.storage.getDirectory();
      const file = await root.getFileHandle("who", { create: true });
      const writable = await file.createWritable();
      await writable.write(location.origin);
      await writable.close();
    `;
    const list = `
      const root = await navigator.storage.getDirectory();
      const out = [];
      for await (const [name, handle] of root) {
        out.push(name + "=" + await (await handle.getFile()).text());
      }
      console.log(JSON.stringify(out));
    `;
    const a = "http://a.example/";
    const b = "https://b.example:8443/";
    for (const location of [a, b]) {
      const { success, stderr } = await runChild(write, { location, env });
      assert(success, stderr);
    }
    for (const location of [a, b]) {
      const { success, stdout, stderr } = await runChild(list, {
        location,
        env,
      });
      assert(success, stderr);
      assertEquals(JSON.parse(stdout), [
        `who=${new URL(location).origin}`,
      ]);
    }
    for (const location of [a, b]) {
      await Deno.stat(
        join(await originFolder(location, denoDir), "root", "who"),
      );
    }
  } finally {
    await Deno.remove(denoDir, { recursive: true });
  }
});

// A symlink in the folder is absent: not listed, not opened, not followed.
Deno.test(
  { ignore: Deno.build.os === "windows" },
  async function opfsSymlinksAreIgnored() {
    const tmp = await Deno.makeTempDir();
    const outside = join(tmp, "outside.txt");
    await Deno.writeTextFile(outside, "outside");
    try {
      await withDir(async (dir) => {
        await dir.getFileHandle("real", { create: true });
        const folder = join(await originFolder(LOCATION), "root", dir.name);
        await Deno.symlink(outside, join(folder, "link"));
        await Deno.symlink(tmp, join(folder, "dirlink"));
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
        assertEquals(await Deno.readTextFile(outside), "outside");
        await Deno.remove(join(folder, "link"));
        await Deno.remove(join(folder, "dirlink"));
      });
    } finally {
      await Deno.remove(tmp, { recursive: true });
    }
  },
);
