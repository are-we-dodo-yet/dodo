// Copyright 2026 Brainwires. MIT license.

// Prints, as JSON, the origin folder this process gets with its flags and
// environment: `{ available, source, storageKey, folder | error }`.

import { resolveOrigin } from "../../origin.ts";

const origin = resolveOrigin();
let folder: string | null = null;
let error: string | null = null;
try {
  folder = await origin.folder();
} catch (err) {
  error = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
}
console.log(JSON.stringify({
  available: origin.available,
  source: origin.source,
  storageKey: origin.storageKey,
  folder,
  error,
}));
