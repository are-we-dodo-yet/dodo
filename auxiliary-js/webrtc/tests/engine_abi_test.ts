// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// The buffer convention (engine_abi.ts) over a stand-in for the generated
// class: results that fit, results that wait for `takeResult`, error codes,
// the drain's sizing, `nonblocking` results; and `resolveWake`.

import { assert, assertEquals } from "@std/assert";
import {
  adaptEngine,
  ASYNC_RESULT_BYTES,
  drainBatch,
  type RawEngine,
  readBuildId,
  ResultBuffer,
} from "../engine_abi.ts";
import { decodeBatch, encodeBatch } from "../events.ts";
import { resolveWake } from "../mod.ts";

const encoder = new TextEncoder();

/** rtci-ffi's side of the convention, for one thread. */
class RawFake {
  slot: Uint8Array | null = null;
  lastCode = 0;
  lastMessage = "";
  calls: string[] = [];
  queue: Uint8Array[] = [];

  put(out: Uint8Array, cap: number, bytes: Uint8Array): number {
    if (bytes.byteLength <= cap) out.set(bytes);
    else this.slot = bytes;
    return bytes.byteLength;
  }
  fail(code: number, message: string) {
    this.lastCode = code;
    this.lastMessage = message;
    return code;
  }
  takeResult(out: Uint8Array, cap: number) {
    this.calls.push(`take:${cap}`);
    if (this.slot === null) return this.fail(-9, "nothing waits");
    const n = this.slot.byteLength;
    if (n <= cap) {
      out.set(this.slot);
      this.slot = null;
    }
    return n;
  }
  lastError(out: Uint8Array, cap: number) {
    return this.put(out, cap, encoder.encode(this.lastMessage));
  }
  lastErrorCode() {
    return this.lastCode;
  }
  pcCreateOffer(pc: number, _restart: boolean, out: Uint8Array, cap: number) {
    this.calls.push(`offer:${cap}`);
    if (pc !== 1) return this.fail(-9, `Bad resource ID: ${pc}`);
    return this.put(out, cap, encoder.encode("v=0\r\n" + "a=x\r\n".repeat(50)));
  }
  dcSend(
    _pc: number,
    _ch: number,
    _text: boolean,
    data: Uint8Array,
    len: number,
  ) {
    this.calls.push(`send:${len}:${data.byteLength}`);
    return len;
  }
  generateCertificate(
    _alg: string,
    _exp: number,
    out: Uint8Array,
    cap: number,
  ) {
    this.calls.push(`cert:${cap}`);
    return Promise.resolve(this.put(out, cap, encoder.encode('{"id":3}')));
  }
  drainSize(_max: number) {
    return this.queue[0]?.byteLength ?? 0;
  }
  drain(out: Uint8Array, cap: number) {
    // `queue` holds whole encoded batches here (one per drain), for the test.
    const batch = this.queue.shift();
    if (batch === undefined) return 0;
    if (batch.byteLength > cap) {
      this.queue.unshift(batch);
      return batch.byteLength;
    }
    out.set(batch);
    return batch.byteLength;
  }
}

function adapted(fake: RawFake) {
  return adaptEngine(fake as unknown as RawEngine);
}

Deno.test("engine_abi: a result that fits is read in place", () => {
  const fake = new RawFake();
  const results = new ResultBuffer((o, c) => fake.takeResult(o, c), 4096);
  const text = results.text((o, c) => fake.pcCreateOffer(1, false, o, c));
  assert(typeof text === "string" && text.startsWith("v=0"));
  assertEquals(fake.calls, ["offer:4096"]);
});

Deno.test("engine_abi: a result too big is taken once, never re-run", () => {
  const fake = new RawFake();
  const results = new ResultBuffer((o, c) => fake.takeResult(o, c), 16);
  const text = results.text((o, c) => fake.pcCreateOffer(1, false, o, c));
  assert(typeof text === "string" && text.endsWith("a=x\r\n"));
  assertEquals(fake.calls, ["offer:16", "take:1024"]);
  // The buffer grew and is kept for the next call.
  assertEquals(results.capacity, 1024);
  fake.calls = [];
  results.text((o, c) => fake.pcCreateOffer(1, false, o, c));
  assertEquals(fake.calls, ["offer:1024"]);
});

Deno.test("engine_abi: an error code comes back as the empty string", () => {
  const fake = new RawFake();
  const engine = adapted(fake);
  assertEquals(engine.pcCreateOffer(9, false), "");
  assertEquals(engine.lastErrorCode(), -9);
  assertEquals(engine.lastError(), "Bad resource ID: 9");
});

Deno.test("engine_abi: bytes go with their own length", () => {
  const fake = new RawFake();
  const engine = adapted(fake);
  const data = new Uint8Array(new ArrayBuffer(64), 8, 5);
  assertEquals(engine.dcSend(1, 2, false, data), 5);
  assertEquals(fake.calls, ["send:5:5"]);
});

Deno.test("engine_abi: nonblocking calls get a buffer of their own", async () => {
  const fake = new RawFake();
  const engine = adapted(fake);
  assertEquals(await engine.generateCertificate("{}", 0), '{"id":3}');
  assertEquals(fake.calls, [`cert:${ASYNC_RESULT_BYTES}`]);
});

Deno.test("engine_abi: a drain is sized, fresh, and decodes", () => {
  const fake = new RawFake();
  const one = encodeBatch([{ handle: 3, json: { type: "a" } }]);
  fake.queue.push(one);
  const engine = adapted(fake);
  const a = engine.drain(0);
  assertEquals(decodeBatch(a)[0], { handle: 3, event: { type: "a" } });
  // Nothing queued: an empty batch.
  assertEquals(engine.drain(0).byteLength, 0);
});

Deno.test("engine_abi: a drain whose oldest event outgrew its size retries", () => {
  const big = encodeBatch([{ handle: 1, json: { type: "big" } }]);
  let sized = false;
  const raw = {
    // Too small on purpose the first time.
    drainSize: () => (sized ? big.byteLength : 4),
    drain: (out: Uint8Array, cap: number) => {
      sized = true;
      if (big.byteLength > cap) return big.byteLength;
      out.set(big);
      return big.byteLength;
    },
  };
  assertEquals(decodeBatch(drainBatch(raw, 0)).length, 1);
});

Deno.test("engine_abi: buildId through a buffer", () => {
  const id = encoder.encode("rtci-ffi/0.2.0");
  assertEquals(
    readBuildId((out) => {
      out.set(id);
      return id.byteLength;
    }),
    "rtci-ffi/0.2.0",
  );
  assertEquals(readBuildId(() => -11), "");
});

Deno.test("resolveWake: the callback only under a bare ffi grant", () => {
  const state = (s: string) => ({
    querySync: () => ({ state: s as "granted" }),
  });
  assertEquals(resolveWake(undefined, state("granted")), "thread-safe");
  assertEquals(resolveWake("auto", state("granted")), "thread-safe");
  // --allow-ffi=<library>: the global query is not granted.
  assertEquals(resolveWake(undefined, state("prompt")), "poll");
  assertEquals(resolveWake(undefined, state("denied")), "poll");
  assertEquals(
    resolveWake(undefined, {
      querySync: () => {
        throw new Error("no");
      },
    }),
    "poll",
  );
  // Asked for by name: as asked.
  assertEquals(resolveWake("poll", state("granted")), "poll");
  assertEquals(resolveWake("thread-safe", state("prompt")), "thread-safe");
});
