// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// The batch `Engine.drain()` returns (rtci-ffi's src/events.rs),
// little-endian:
//
//   u32 count
//   repeat count:
//     u32 handle                 // the connection; 0 = the engine (gate requests)
//     u32 json_len, json bytes   // one event as JSON; `null` = the resource ended
//     u32 bin_len,  bin bytes    // the payload; an event whose JSON has a
//                                // `data` key gets these bytes as `data`
//
// Payloads are `subarray` views of the drained buffer (a fresh copy per
// drain, so nothing else writes to it): no copy in JavaScript.

/** The engine's own events (gate requests) come on this handle. */
export const ENGINE_HANDLE = 0;

export interface EngineRecord {
  handle: number;
  /** The event (with `data` set from the payload), or `null`: the end. */
  event: Record<string, unknown> | null;
}

const decoder = new TextDecoder();

export class BatchError extends Error {
  constructor(message: string) {
    super(`rtci-ffi sent a malformed event batch: ${message}`);
    this.name = "BatchError";
  }
}

/** Decodes one drained batch. Throws `BatchError` on a malformed one. */
export function decodeBatch(buf: Uint8Array): EngineRecord[] {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let at = 0;
  const u32 = () => {
    if (at + 4 > buf.byteLength) throw new BatchError("truncated");
    const n = view.getUint32(at, true);
    at += 4;
    return n;
  };
  const bytes = (n: number) => {
    if (at + n > buf.byteLength) throw new BatchError("truncated");
    const out = buf.subarray(at, at + n);
    at += n;
    return out;
  };
  // An empty buffer is an empty batch (a drain with nothing queued).
  if (buf.byteLength === 0) return [];
  const count = u32();
  const records: EngineRecord[] = [];
  for (let i = 0; i < count; ++i) {
    const handle = u32();
    const json = bytes(u32());
    const bin = bytes(u32());
    let event: unknown;
    try {
      event = JSON.parse(decoder.decode(json));
    } catch (error) {
      throw new BatchError(`event ${i}: ${(error as Error).message}`);
    }
    if (event !== null && (typeof event !== "object" || Array.isArray(event))) {
      throw new BatchError(`event ${i} is not an object`);
    }
    const record = event as Record<string, unknown> | null;
    if (record !== null && Object.hasOwn(record, "data")) record.data = bin;
    records.push({ handle, event: record });
  }
  if (at !== buf.byteLength) throw new BatchError("trailing bytes");
  return records;
}

/** Encodes a batch (the inverse of `decodeBatch`, for tests and fakes). */
export function encodeBatch(
  records: { handle: number; json: unknown; bin?: Uint8Array }[],
): Uint8Array<ArrayBuffer> {
  const encoder = new TextEncoder();
  const parts = records.map((r) => ({
    handle: r.handle,
    json: encoder.encode(JSON.stringify(r.json)),
    bin: r.bin ?? new Uint8Array(),
  }));
  const size = parts.reduce((n, p) => n + 12 + p.json.length + p.bin.length, 4);
  const out = new Uint8Array(size);
  const view = new DataView(out.buffer);
  let at = 0;
  view.setUint32(at, parts.length, true);
  at += 4;
  for (const p of parts) {
    view.setUint32(at, p.handle, true);
    view.setUint32(at + 4, p.json.length, true);
    out.set(p.json, at + 8);
    at += 8 + p.json.length;
    view.setUint32(at, p.bin.length, true);
    out.set(p.bin, at + 4);
    at += 4 + p.bin.length;
  }
  return out;
}
