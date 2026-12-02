// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// Loading and fetching rtci-ffi without the library or the network: the
// directory resolution, the pinned-digest check (a mismatch, a missing file,
// a target with no prebuilt library), and fetchLibrary over a fake fetch
// (a download that doesn't match its pin writes nothing).

import { assert, assertEquals, assertRejects, assertThrows } from "@std/assert";
import {
  directoryUrl,
  LIBRARY_DIR_ENV,
  LibraryError,
  resolveLibraryDir,
  verifyFiles,
  verifyLibrary,
} from "../library.ts";
import { fetchLibrary } from "../fetch.ts";
import {
  BINDINGS_FILE,
  libraryFileName,
  PINNED_SHA256,
  RELEASE_BASE_URL,
  releaseFiles,
  RUST_TYPE_FILE,
  sha256Hex,
} from "../release.ts";

const encoder = new TextEncoder();

Deno.test("library: directoryUrl takes paths and file: URLs", () => {
  assertEquals(directoryUrl("/opt/rtci-ffi").href, "file:///opt/rtci-ffi/");
  assertEquals(directoryUrl("/opt/rtci-ffi/").href, "file:///opt/rtci-ffi/");
  assertEquals(
    directoryUrl("C:\\rtci ffi").href,
    "file:///C:/rtci%20ffi/",
  );
  assertEquals(
    directoryUrl(new URL("file:///opt/x")).href,
    "file:///opt/x/",
  );
  assertEquals(directoryUrl("file:///opt/x").href, "file:///opt/x/");
  assertThrows(
    () => directoryUrl("https://example.com/rtci-ffi/"),
    LibraryError,
    "must be local",
  );
});

Deno.test("library: an explicit dir wins; none at all is an error", () => {
  assertEquals(resolveLibraryDir("/opt/r").href, "file:///opt/r/");
  const envState = Deno.permissions.querySync({
    name: "env",
    variable: LIBRARY_DIR_ENV,
  }).state;
  if (envState !== "granted") {
    // Without --allow-env=RTCI_FFI_DIR the variable is never read.
    assertThrows(() => resolveLibraryDir(), LibraryError, LIBRARY_DIR_ENV);
  }
});

Deno.test("library: each target needs its library and both bindings files", () => {
  assertEquals(releaseFiles("x86_64-unknown-linux-gnu"), [
    "rtci_ffi.x86_64-unknown-linux-gnu.so",
    BINDINGS_FILE,
    RUST_TYPE_FILE,
  ]);
  assertEquals(
    releaseFiles("aarch64-apple-darwin")[0],
    "rtci_ffi.aarch64-apple-darwin.dylib",
  );
  assertEquals(
    releaseFiles("x86_64-pc-windows-msvc")[0],
    "rtci_ffi.x86_64-pc-windows-msvc.dll",
  );
  assertEquals(
    libraryFileName("x86_64-unknown-linux-gnu", "linux"),
    "rtci_ffi.x86_64-unknown-linux-gnu.so",
  );
});

Deno.test("library: verifyFiles accepts matching bytes, refuses others", async () => {
  const dir = new URL("file:///virtual/");
  const files: Record<string, Uint8Array<ArrayBuffer>> = {
    "a.bin": encoder.encode("alpha"),
    "b.bin": encoder.encode("beta"),
  };
  const read = (url: URL) => {
    const name = url.pathname.split("/").pop()!;
    if (!Object.hasOwn(files, name)) {
      return Promise.reject(new Deno.errors.NotFound(name));
    }
    return Promise.resolve(files[name]);
  };
  const digests = {
    "a.bin": await sha256Hex(files["a.bin"]),
    "b.bin": await sha256Hex(encoder.encode("not beta")),
    "c.bin": await sha256Hex(encoder.encode("gamma")),
  };
  await verifyFiles(dir, ["a.bin"], digests, read);
  await assertRejects(
    () => verifyFiles(dir, ["a.bin", "b.bin"], digests, read),
    LibraryError,
    "refusing to load it",
  );
  await assertRejects(
    () => verifyFiles(dir, ["c.bin"], digests, read),
    LibraryError,
    "is missing",
  );
  await assertRejects(
    () => verifyFiles(dir, ["d.bin"], digests, read),
    LibraryError,
    "has no d.bin",
  );
});

Deno.test("library: the pinned digests refuse a library that isn't the release's", async () => {
  const read = () => Promise.resolve(encoder.encode("not rtci-ffi"));
  await assertRejects(
    () =>
      verifyFiles(
        new URL("file:///virtual/"),
        releaseFiles("x86_64-unknown-linux-gnu"),
        PINNED_SHA256,
        read,
      ),
    LibraryError,
    "is not rtci-ffi v0.3.0's",
  );
  await assertRejects(
    () =>
      verifyFiles(
        new URL("file:///virtual/"),
        releaseFiles("riscv64gc-unknown-linux-gnu"),
        PINNED_SHA256,
        read,
      ),
    LibraryError,
    "prebuilt targets",
  );
});

Deno.test("library: verifyLibrary refuses a directory of other files before importing anything", async () => {
  const dir = await Deno.makeTempDir();
  try {
    for (const name of releaseFiles()) {
      await Deno.writeTextFile(`${dir}/${name}`, `throw new Error("ran");\n`);
    }
    await assertRejects(
      () => verifyLibrary({ dir }),
      LibraryError,
      "refusing to load it",
    );
  } finally {
    await Deno.remove(dir, { recursive: true });
  }
});

Deno.test("fetch: a download that doesn't match its pin writes nothing", async () => {
  const parent = await Deno.makeTempDir();
  const dir = `${parent}/rtci-ffi`;
  const requested: string[] = [];
  const fakeFetch = ((input: URL | RequestInfo) => {
    requested.push(String(input));
    return Promise.resolve(new Response("tampered"));
  }) as typeof fetch;
  try {
    await assertRejects(
      () =>
        fetchLibrary({
          dir,
          targets: ["x86_64-unknown-linux-gnu"],
          fetch: fakeFetch,
        }),
      LibraryError,
      "nothing was written",
    );
    assertEquals(requested, [
      `${RELEASE_BASE_URL}rtci_ffi.x86_64-unknown-linux-gnu.so`,
    ]);
    let exists = true;
    try {
      await Deno.stat(dir);
    } catch {
      exists = false;
    }
    assert(!exists, "the directory was created");
  } finally {
    await Deno.remove(parent, { recursive: true });
  }
});

Deno.test("fetch: an HTTP error and an unknown target are refused", async () => {
  const notFound = (() =>
    Promise.resolve(
      new Response("no", { status: 404 }),
    )) as unknown as typeof fetch;
  await assertRejects(
    () =>
      fetchLibrary({
        dir: "/nonexistent/rtci-ffi",
        targets: ["aarch64-apple-darwin"],
        fetch: notFound,
      }),
    LibraryError,
    "HTTP 404",
  );
  let called = false;
  await assertRejects(
    () =>
      fetchLibrary({
        dir: "/nonexistent/rtci-ffi",
        targets: ["riscv64gc-unknown-linux-gnu"],
        fetch: (() => {
          called = true;
          return Promise.resolve(new Response(""));
        }) as unknown as typeof fetch,
      }),
    LibraryError,
    "no prebuilt library",
  );
  assert(!called);
});
