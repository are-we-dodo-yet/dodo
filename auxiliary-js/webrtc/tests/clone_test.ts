// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// clone.ts without the library: tokens in and out, the postMessage and
// MessageEvent wrappers over a real MessageChannel, and the transfer bridge
// 05_transfer.js runs on.

import {
  assert,
  assertEquals,
  assertStrictEquals,
  assertThrows,
} from "@std/assert";
import {
  type CloneHooks,
  compactViews,
  createTransferBridge,
  decodeMessage,
  encodeMessage,
  ENVELOPE,
  installCloneHooks,
  TOKEN,
} from "../clone.ts";

const brand = Symbol("brand");

class FakeChannel {
  [brand] = "RTCDataChannel";
  detached = false;
  constructor(public label: string) {}
}

class FakeFrame {
  constructor(public bytes: number[]) {}
  [brand]() {
    return { type: "RTCEncodedAudioFrame", bytes: this.bytes };
  }
}

function hooks(): CloneHooks & { ports: MessageChannel[] } {
  const ports: MessageChannel[] = [];
  return {
    ports,
    brand,
    sendChannel(channel) {
      const c = channel as FakeChannel;
      c.detached = true;
      const mc = new MessageChannel();
      ports.push(mc);
      return { port: mc.port2, holder: { label: c.label } };
    },
    receiveChannel(_port, holder) {
      return new FakeChannel((holder as { label: string }).label);
    },
    deserialize(serialized) {
      return new FakeFrame(
        (serialized as unknown as { bytes: number[] }).bytes,
      );
    },
  };
}

function closeAll(h: { ports: MessageChannel[] }) {
  for (const mc of h.ports) {
    mc.port1.close();
    mc.port2.close();
  }
}

Deno.test("clone: a message without WebRTC objects passes untouched", () => {
  const h = hooks();
  const message = { a: [1, { b: new Uint8Array(2) }], m: new Map([[1, 2]]) };
  const transfer = [new ArrayBuffer(1)];
  const out = encodeMessage(h, message, transfer);
  assertEquals(out.changed, false);
  assertStrictEquals(out.message, message);
  assertEquals(out.transfer, transfer);
  assertStrictEquals(decodeMessage(h, message), message);
});

Deno.test("clone: a channel in the transfer list becomes a token and its port", () => {
  const h = hooks();
  const dc = new FakeChannel("chat");
  const other = new ArrayBuffer(4);
  const out = encodeMessage(h, { dc, n: 1 }, [dc, other]);
  assert(out.changed);
  assert(dc.detached);
  const env = out.message as Record<string, unknown>;
  assertEquals(env[ENVELOPE], 1);
  const value = env.value as { dc: Record<string, unknown>; n: number };
  assertEquals(value.n, 1);
  assertEquals(value.dc[TOKEN], "RTCDataChannel");
  assertEquals(value.dc.holder, { label: "chat" });
  assertStrictEquals(value.dc.port, h.ports[0].port2);
  assertEquals(out.transfer, [h.ports[0].port2, other]);
  // And back.
  const back = decodeMessage(h, out.message) as { dc: FakeChannel };
  assert(back.dc instanceof FakeChannel);
  assertEquals(back.dc.label, "chat");
  closeAll(h);
});

Deno.test("clone: a channel outside the transfer list is a DataCloneError", () => {
  const h = hooks();
  const e = assertThrows(() =>
    encodeMessage(h, [new FakeChannel("x")], [])
  ) as DOMException;
  assertEquals(e.name, "DataCloneError");
  const dc = new FakeChannel("y");
  const twice = assertThrows(() => encodeMessage(h, dc, [dc, dc]));
  assertEquals((twice as DOMException).name, "DataCloneError");
  closeAll(h);
});

Deno.test("clone: branded objects serialize anywhere in the graph, cycles kept", () => {
  const h = hooks();
  const frame = new FakeFrame([1, 2]);
  const cyclic: Record<string, unknown> = { frame };
  cyclic.self = cyclic;
  const message = {
    list: [frame, 3],
    map: new Map<unknown, unknown>([["f", frame]]),
    set: new Set([frame]),
    cyclic,
  };
  const out = encodeMessage(h, message, []);
  assert(out.changed);
  const back = decodeMessage(
    h,
    structuredClone(out.message),
  ) as typeof message;
  assert(back.list[0] instanceof FakeFrame);
  assertEquals((back.list[0] as FakeFrame).bytes, [1, 2]);
  assert(back.map.get("f") instanceof FakeFrame);
  assert([...back.set][0] instanceof FakeFrame);
  assertStrictEquals(back.cyclic.self, back.cyclic);
  assert(back.cyclic.frame instanceof FakeFrame);
});

Deno.test({
  name: "clone: the wrappers carry a frame across a real MessageChannel",
  sanitizeResources: false,
  async fn() {
    const h = hooks();
    const uninstall = installCloneHooks(h);
    const { port1, port2 } = new MessageChannel();
    try {
      const got = new Promise<unknown>((resolve) => {
        port2.onmessage = (e) => resolve(e.data);
      });
      port1.postMessage({ frame: new FakeFrame([9]) });
      const data = await got as { frame: FakeFrame };
      assert(data.frame instanceof FakeFrame);
      assertEquals(data.frame.bytes, [9]);
      // A plain message is as it was.
      const plain = new Promise<unknown>((resolve) => {
        port2.onmessage = (e) => resolve(e.data);
      });
      port1.postMessage({ plain: true }, { transfer: [] });
      assertEquals(await plain, { plain: true });
      // MessageEvent made by hand still has its data.
      assertEquals(new MessageEvent("message", { data: 5 }).data, 5);
    } finally {
      port1.close();
      port2.close();
      uninstall();
    }
    // Removed: MessageEvent's data is an own property again, and
    // postMessage the prototype's.
    assertEquals(
      Object.getOwnPropertyDescriptor(MessageEvent.prototype, "data"),
      undefined,
    );
    assertEquals(new MessageEvent("message", { data: 6 }).data, 6);
  },
});

Deno.test({
  name: "clone: the bridge records a holder and hands it to the receiver",
  sanitizeResources: false,
  fn() {
    const bridge = createTransferBridge(MessageChannel);
    const { port1, port2 } = new bridge.MessageChannel();
    try {
      port1.postMessage({ label: "first" });
      port1.postMessage({ t: "later" });
      assertEquals(bridge.holderOf(port2), { label: "first" });
      const resource = bridge.getTransferableResource("MessagePort");
      assertStrictEquals(resource.send(port2), port2);
      assertStrictEquals(resource.receive(port2), port2);
      assertEquals(bridge.recvMessageSync(port2), null);
      bridge.expect(port2, { label: "first" });
      const raw = bridge.recvMessageSync(bridge.getMessagePortId(port2)!);
      assertEquals(bridge.deserializeJsMessageData(raw)[0], {
        label: "first",
      });
      // Taken once.
      assertEquals(bridge.recvMessageSync(port2), null);
      assertThrows(() => bridge.getTransferableResource("Other"));
    } finally {
      port1.close();
      port2.close();
    }
  },
});

Deno.test("clone: a forwarded payload's view is sliced off its batch", () => {
  const batch = new Uint8Array(1024);
  batch.set([1, 2, 3], 100);
  const message = { t: "message", text: false, data: batch.subarray(100, 103) };
  const out = compactViews(message) as typeof message;
  assertEquals(out.data.buffer.byteLength, 3);
  assertEquals(Array.from(out.data), [1, 2, 3]);
  assertEquals(message.data.buffer.byteLength, 1024, "the original untouched");
  // Whole buffers and other values are as they were.
  const whole = { data: new Uint8Array(4) };
  assertStrictEquals(compactViews(whole), whole);
  assertStrictEquals(compactViews("x"), "x");
});
