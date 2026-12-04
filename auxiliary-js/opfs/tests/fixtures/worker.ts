// Copyright 2026 Brainwires. MIT license.
// deno-lint-ignore-file no-explicit-any

// A worker that installs the shim itself (handles can't be posted to it):
// first with the defaults (a worker has no storage key of its own), then
// over the folder the main thread names. Posts what it saw.

import { install } from "../../mod.ts";

const scope = self as any;

scope.onmessage = async (event: MessageEvent<{ dir: string }>) => {
  const result: Record<string, unknown> = {};
  const nav = scope.navigator;
  const defaults = install();
  try {
    await nav.storage.getDirectory();
    result.withoutKey = "resolved";
  } catch (err) {
    result.withoutKey = (err as Error).name;
  }
  defaults.dispose();
  const opfs = install({ dir: event.data.dir });
  result.installed = opfs.installed;
  result.hasPersist = typeof nav.storage.persist;
  const root = await nav.storage.getDirectory();
  const file = await root.getFileHandle("from-main");
  result.text = await (await file.getFile()).text();
  const back = await root.getFileHandle("from-worker", { create: true });
  const writable = await back.createWritable();
  await writable.write("hello from the worker");
  await writable.close();
  opfs.dispose();
  scope.postMessage(result);
  scope.close();
};
