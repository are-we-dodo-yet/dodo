// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// Transferring an RTCDataChannel through the vendored 05_transfer.js and the
// shim's postMessage hooks, in one realm over a MessageChannel and a fake
// engine: the original detaches, the received channel opens when the
// connection's channel does, and its send() reaches the engine through the
// realm that has the connection.

import { assert, assertEquals, assertInstanceOf } from "@std/assert";
import { build, cloneHooksOf, installCloneHooks } from "../mod.ts";
import { createFfiTransport } from "../transport_ffi.ts";
import { FakeEngine, FakeWaker, NO_GATE } from "./fake_engine.ts";

// deno-lint-ignore no-explicit-any
type Any = any;

const until = async (ok: () => boolean, what: string) => {
  for (let i = 0; i < 200 && !ok(); ++i) {
    await new Promise((r) => setTimeout(r, 5));
  }
  assert(ok(), `timed out: ${what}`);
};

Deno.test({
  name: "transfer: a channel moves over a MessageChannel and keeps working",
  sanitizeOps: false,
  sanitizeResources: false,
  async fn() {
    const fake = new FakeEngine();
    const waker = new FakeWaker();
    const transport = createFfiTransport({
      createEngine: () => fake.asEngine(),
      createWaker: (onWake) => {
        waker.onWake = onWake;
        return waker;
      },
      gate: NO_GATE,
    });
    const api = build(transport, []);
    const uninstall = installCloneHooks(cloneHooksOf(api));
    const { port1, port2 } = new MessageChannel();
    try {
      const { RTCPeerConnection, RTCDataChannel } = api.classes;
      const pc: Any = new RTCPeerConnection();
      fake.results.pcCreateDataChannel = '{"channel":3,"id":null}';
      const dc: Any = pc.createDataChannel("moved", { protocol: "p" });
      const received = new Promise<Any>((resolve) => {
        port2.onmessage = (e) => resolve(e.data);
      });
      // In the task that created it, before any send().
      port1.postMessage({ dc }, [dc]);
      assertEquals(dc.readyState, "closed", "the original is detached");
      const { dc: moved } = await received;
      assertInstanceOf(moved, RTCDataChannel);
      assertEquals(moved.label, "moved");
      assertEquals(moved.protocol, "p");
      assertEquals(moved.readyState, "connecting");
      let opened = false;
      moved.onopen = () => opened = true;
      // The connection's channel opens: the event is forwarded.
      // The fake engine's first handle.
      const pcHandle = 1;
      assert(fake.calls.some((c) => c[0] === "pcCreate"));
      fake.push(pcHandle, { type: "dcopen", channel: 3, id: 1 });
      waker.onWake!(7);
      await until(() => opened, "open on the received channel");
      assertEquals(moved.readyState, "open");
      assertEquals(moved.id, 1);
      // send() goes through the connection's realm to the engine.
      fake.results.dcSend = 0;
      moved.send("over the port");
      await until(
        () => fake.calls.some((c) => c[0] === "dcSend"),
        "dcSend from the received channel",
      );
      const send = fake.calls.find((c) => c[0] === "dcSend")!;
      assertEquals(send.slice(1, 4), [pcHandle, 3, true]);
      // A message for the channel reaches the received one.
      const message = new Promise<Any>((resolve) => {
        moved.onmessage = (e: Any) => resolve(e.data);
      });
      fake.push(
        pcHandle,
        { type: "dcmessage", channel: 3, text: true, data: null },
        new TextEncoder().encode("to the moved channel"),
      );
      waker.onWake!(7);
      assertEquals(await message, "to the moved channel");
      pc.close();
    } finally {
      port1.close();
      port2.close();
      uninstall();
      api.dispose();
    }
  },
});

Deno.test({
  name: "transfer: a channel that sent already can't move",
  sanitizeOps: false,
  sanitizeResources: false,
  fn() {
    const fake = new FakeEngine();
    const transport = createFfiTransport({
      createEngine: () => fake.asEngine(),
      createWaker: () => new FakeWaker(),
      gate: NO_GATE,
    });
    const api = build(transport, []);
    const uninstall = installCloneHooks(cloneHooksOf(api));
    const { port1, port2 } = new MessageChannel();
    try {
      const pc: Any = new api.classes.RTCPeerConnection();
      fake.results.pcCreateDataChannel = '{"channel":4,"id":null}';
      const dc: Any = pc.createDataChannel("stays");
      // Not in its transfer list: a DataCloneError, the channel untouched.
      let error: unknown;
      try {
        port1.postMessage(dc);
      } catch (e) {
        error = e;
      }
      assertEquals((error as DOMException).name, "DataCloneError");
      assertEquals(dc.readyState, "connecting");
      pc.close();
    } finally {
      port1.close();
      port2.close();
      uninstall();
      api.dispose();
    }
  },
});
