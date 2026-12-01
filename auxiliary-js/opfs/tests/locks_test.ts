// Copyright 2026 Brainwires. MIT license.
// deno-lint-ignore-file no-explicit-any

// Locks, ported from the fork's tests/unit/opfs_test.ts: OS file locks
// (`FsFile.tryLock`) on a lock file per entry in `locks/`, named by the
// SHA-256 of the entry's encoded path, the fork's layout.

import { assert, assertEquals } from "@std/assert";
import { load } from "../mod.ts";
import {
  assertRejectsDom,
  fixture,
  folderGrants,
  joinPath,
  readText,
  sha256Hex,
  withDir,
} from "./helpers.ts";

// Locks between two handles of one process: a writable takes a shared lock
// ("siloed"), or an exclusive one ("exclusive", tentative); a conflict is
// NoModificationAllowedError, and so is removing or moving a locked file.
Deno.test("locks: between two handles", async () => {
  await withDir(async (dir) => {
    const a = await dir.getFileHandle("locked", { create: true });
    const b = await dir.getFileHandle("locked");
    const shared1 = await a.createWritable();
    const shared2 = await b.createWritable();
    await assertRejectsDom(
      () => b.createWritable({ mode: "exclusive" }),
      "NoModificationAllowedError",
    );
    await assertRejectsDom(
      () => dir.removeEntry("locked"),
      "NoModificationAllowedError",
    );
    await assertRejectsDom(() => a.move("other"), "NoModificationAllowedError");
    await shared1.close();
    await shared2.close();
    const exclusive = await a.createWritable({ mode: "exclusive" });
    await assertRejectsDom(
      () => b.createWritable(),
      "NoModificationAllowedError",
    );
    await exclusive.close();
    await dir.removeEntry("locked");
  });
});

// Two instances over one folder (two workers, or two shims in one realm)
// share nothing but the OS locks.
Deno.test("locks: between two instances over one folder", async () => {
  await withDir(async (dir, _opfs, folder) => {
    const file = await dir.getFileHandle("x", { create: true });
    const other = load({ dir: folder });
    const otherRoot = await other.storage.getDirectory();
    const otherFile = await (await otherRoot.getDirectoryHandle(dir.name))
      .getFileHandle("x");
    const writable = await file.createWritable({ mode: "exclusive" });
    await assertRejectsDom(
      () => otherFile.createWritable(),
      "NoModificationAllowedError",
    );
    await writable.close();
    const again = await otherFile.createWritable();
    await again.close();
  });
});

// The lock file's place: locks/<SHA-256 hex of "root/<encoded path>">,
// removed with its entry.
Deno.test("locks: the lock file layout is the fork's", async () => {
  await withDir(async (dir, opfs, folder) => {
    const file = await dir.getFileHandle("Locked File", { create: true });
    const writable = await file.createWritable();
    const encoded = `root/${opfs.encodeName(dir.name)}/${
      opfs.encodeName("Locked File")
    }`;
    const lockFile = joinPath(folder, "locks", await sha256Hex(encoded));
    assert((await Deno.lstat(lockFile)).isFile, lockFile);
    await writable.close();
    await dir.removeEntry("Locked File");
    let gone = false;
    try {
      await Deno.lstat(lockFile);
    } catch (err) {
      gone = err instanceof Deno.errors.NotFound;
    }
    assert(gone, "the lock file goes with its entry");
  });
});

// Locks between two processes of the origin: the OS's.
Deno.test("locks: between two processes", async () => {
  await withDir(async (dir, _opfs, folder) => {
    const file = await dir.getFileHandle("cross", { create: true });
    const env = { ...Deno.env.toObject(), OPFS_DIR: folder };
    const child = new Deno.Command(Deno.execPath(), {
      args: [
        "run",
        "--no-prompt",
        "--no-lock",
        "--no-config",
        "--allow-env=OPFS_DIR,DENO_DIR",
        ...folderGrants(folder),
        fixture("lock_child.ts"),
        dir.name,
      ],
      env,
      clearEnv: true,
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
    }
  });
});
