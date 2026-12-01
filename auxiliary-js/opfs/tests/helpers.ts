// Copyright 2026 Brainwires. MIT license.
// deno-lint-ignore-file no-explicit-any

// Shared by the tests: an OPFS over a temporary origin folder, the
// assertions on DOMException names, and running a fixture in a child
// process with chosen grants.

import { assert, assertEquals, assertRejects } from "@std/assert";
import { load, type ShimOpfs } from "../mod.ts";
import { joinPath } from "../origin.ts";

export { joinPath };

export function uniqueName(prefix: string): string {
  return `${prefix}-${crypto.randomUUID()}`;
}

export async function assertRejectsDom(
  fn: () => Promise<unknown>,
  name: string,
): Promise<DOMException> {
  const err = await assertRejects(fn);
  assert(err instanceof DOMException, `expected a DOMException, got ${err}`);
  assertEquals(err.name, name, err.message);
  return err;
}

export async function assertRejectsType(
  fn: () => Promise<unknown>,
): Promise<void> {
  const err = await assertRejects(fn);
  assert(err instanceof TypeError, `expected a TypeError, got ${err}`);
}

/** Runs `fn` with an OPFS over a new temporary origin folder, removed
 * afterwards. */
export async function withOpfs(
  fn: (opfs: ShimOpfs, folder: string) => Promise<void>,
): Promise<void> {
  const folder = await Deno.makeTempDir({ prefix: "opfs-shim-" });
  try {
    await fn(load({ dir: folder }), folder);
  } finally {
    await Deno.remove(folder, { recursive: true });
  }
}

/** Runs `fn` with a fresh directory beneath the root of a new temporary
 * origin folder. */
export async function withDir(
  fn: (dir: any, opfs: ShimOpfs, folder: string) => Promise<void>,
): Promise<void> {
  await withOpfs(async (opfs, folder) => {
    const root = await opfs.storage.getDirectory();
    const name = uniqueName("t");
    const dir = await root.getDirectoryHandle(name, { create: true });
    await fn(dir, opfs, folder);
  });
}

export async function writeText(handle: any, text: string): Promise<void> {
  const writable = await handle.createWritable();
  await writable.write(text);
  await writable.close();
}

export async function readText(handle: any): Promise<string> {
  return await (await handle.getFile()).text();
}

export async function names(dir: any): Promise<string[]> {
  const out = [];
  for await (const [name, handle] of dir) {
    out.push(handle.kind === "directory" ? `${name}/` : name);
  }
  return out.sort();
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

/** A fixture's URL (`deno run` takes a file: URL as it takes a path). */
export function fixture(name: string): string {
  return new URL(`./fixtures/${name}`, import.meta.url).href;
}

export interface ChildResult {
  success: boolean;
  code: number;
  stdout: string;
  stderr: string;
}

/** Runs `deno run --no-prompt --no-lock --no-config <flags> <fixture>
 * <args>` with this test's runtime, `env` added to the environment and
 * `OPFS_DIR` cleared unless `env` sets it. */
export async function runChild(
  fixtureName: string,
  options: {
    flags?: string[];
    args?: string[];
    env?: Record<string, string>;
  } = {},
): Promise<ChildResult> {
  const env: Record<string, string> = { ...Deno.env.toObject() };
  delete env.OPFS_DIR;
  Object.assign(env, options.env ?? {});
  const { success, code, stdout, stderr } = await new Deno.Command(
    Deno.execPath(),
    {
      args: [
        "run",
        "--no-prompt",
        "--no-lock",
        "--no-config",
        ...(options.flags ?? []),
        fixture(fixtureName),
        ...(options.args ?? []),
      ],
      env,
      clearEnv: true,
      stdout: "piped",
      stderr: "piped",
    },
  ).output();
  const decoder = new TextDecoder();
  return {
    success,
    code,
    stdout: decoder.decode(stdout),
    stderr: decoder.decode(stderr),
  };
}

/** The grants a child needs for the origin folder `folder`. */
export function folderGrants(folder: string): string[] {
  return [`--allow-read=${folder}`, `--allow-write=${folder}`];
}
