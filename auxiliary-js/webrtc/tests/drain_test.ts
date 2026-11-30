// Copyright 2026 Brainwires. MIT OR Apache-2.0.

import { assert, assertEquals, assertThrows } from "@std/assert";
import { BatchError, decodeBatch, encodeBatch } from "../events.ts";

Deno.test("drain: decodes records, handles, JSON and the end marker", () => {
  const buf = encodeBatch([
    { handle: 0, json: { type: "gaterequest", ticket: 1 } },
    { handle: 3, json: { type: "signalingstatechange", state: "stable" } },
    { handle: 3, json: null },
  ]);
  const records = decodeBatch(buf);
  assertEquals(records.length, 3);
  assertEquals(records[0], {
    handle: 0,
    event: { type: "gaterequest", ticket: 1 },
  });
  assertEquals(records[1].handle, 3);
  assertEquals(records[1].event?.state, "stable");
  assertEquals(records[2], { handle: 3, event: null });
});

Deno.test("drain: a `data` key gets the payload as a view of the batch", () => {
  const payload = new Uint8Array([1, 2, 3, 250]);
  const buf = encodeBatch([
    {
      handle: 5,
      json: { type: "dcmessage", channel: 1, data: null },
      bin: payload,
    },
    { handle: 5, json: { type: "dcmessage", channel: 1, data: null } },
  ]);
  const [first, second] = decodeBatch(buf);
  const data = first.event?.data as Uint8Array;
  assertEquals(Array.from(data), [1, 2, 3, 250]);
  // No copy: a subarray of the drained buffer.
  assert(data.buffer === buf.buffer);
  // An empty payload is an empty array, not null.
  assertEquals((second.event?.data as Uint8Array).length, 0);
});

Deno.test("drain: a payload without a `data` key is not attached", () => {
  const [record] = decodeBatch(
    encodeBatch([{ handle: 1, json: { type: "x" }, bin: new Uint8Array([9]) }]),
  );
  assertEquals(record.event, { type: "x" });
});

Deno.test("drain: an empty buffer and a zero count are empty batches", () => {
  assertEquals(decodeBatch(new Uint8Array()), []);
  assertEquals(decodeBatch(new Uint8Array(4)), []);
});

Deno.test("drain: malformed batches throw BatchError", () => {
  const good = encodeBatch([{ handle: 1, json: { a: 1 } }]);
  assertThrows(
    () => decodeBatch(good.subarray(0, good.length - 1)),
    BatchError,
  );
  const trailing = new Uint8Array(good.length + 1);
  trailing.set(good);
  assertThrows(() => decodeBatch(trailing), BatchError, "trailing");
  // Bad JSON.
  const bad = encodeBatch([{ handle: 1, json: { a: 1 } }]);
  bad[13] = 0x21; // `{"a":1}` becomes `{!a":1}`
  assertThrows(() => decodeBatch(bad), BatchError);
  // A JSON value that is not an object.
  assertThrows(
    () => decodeBatch(encodeBatch([{ handle: 1, json: [1] }])),
    BatchError,
    "not an object",
  );
});

Deno.test("drain: reads little-endian lengths", () => {
  // count 1, handle 0x01020304, json "{}" (2), bin 0.
  // deno-fmt-ignore
  const buf = new Uint8Array([
    1, 0, 0, 0,
    4, 3, 2, 1,
    2, 0, 0, 0, 0x7b, 0x7d,
    0, 0, 0, 0,
  ]);
  assertEquals(decodeBatch(buf), [{ handle: 0x01020304, event: {} }]);
});
