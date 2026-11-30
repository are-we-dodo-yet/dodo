// Copyright 2026 Brainwires. MIT OR Apache-2.0.

import {
  assert,
  assertEquals,
  assertInstanceOf,
  assertRejects,
  assertThrows,
} from "@std/assert";
import {
  createFfiTransport,
  decodeJsonAndBytes,
  parseIceServerUrl,
  toJson,
  UNSUPPORTED,
} from "../transport_ffi.ts";
import { FakeEngine, FakeWaker, NO_GATE } from "./fake_engine.ts";

function setup(opts: { poll?: boolean } = {}) {
  const fake = new FakeEngine();
  const waker = new FakeWaker();
  const reported: unknown[] = [];
  const t = createFfiTransport({
    createEngine: () => fake.asEngine(),
    createWaker: (onWake) => {
      waker.onWake = onWake;
      return waker;
    },
    gate: NO_GATE,
    wake: opts.poll ? "poll" : undefined,
    reportError: (e) => reported.push(e),
  });
  // deno-lint-ignore no-explicit-any
  const ops = t.transport as any;
  return { fake, waker, t, ops, reported };
}

const tick = () => new Promise((r) => setTimeout(r, 0));

Deno.test("transport: no engine (and no thread) until the first op", () => {
  const { fake, t, ops } = setup();
  assertEquals(t.engineStarted, false);
  ops.op_webrtc_certificate_drop(3); // never starts one
  ops.op_webrtc_pc_close(1);
  assertEquals(t.engineStarted, false);
  assertEquals(ops.op_webrtc_pc_create({ iceServers: [] }), 1);
  assertEquals(t.engineStarted, true);
  assertEquals(fake.calls[0][0], "gateAttach");
  assertEquals(fake.calls[1][0], "setWaker");
  assertEquals(fake.calls[2], ["pcCreate", '{"iceServers":[]}']);
  t.dispose();
  assert(fake.disposed);
});

Deno.test("transport: events reach pc_next_events through a wake and a drain", async () => {
  const { fake, waker, t, ops } = setup();
  const pc = ops.op_webrtc_pc_create({});
  const next = ops.op_webrtc_pc_next_events(pc);
  fake.push(pc, { type: "signalingstatechange", state: "have-local-offer" });
  fake.push(
    pc,
    { type: "dcmessage", channel: 2, text: false, data: null },
    new Uint8Array([7, 8]),
  );
  fake.push(99, { type: "other connection" });
  waker.onWake!(7);
  const events = await next;
  assertEquals(events.length, 2);
  assertEquals(events[0].state, "have-local-offer");
  assertEquals(Array.from(events[1].data), [7, 8]);
  // Another connection's events wait for its own pc_next_events.
  assertEquals(await ops.op_webrtc_pc_next_events(99), [{
    type: "other connection",
  }]);
  // Queued before the call: resolved at once.
  fake.push(pc, { type: "x" });
  waker.onWake!(7);
  assertEquals(await ops.op_webrtc_pc_next_events(pc), [{ type: "x" }]);
  t.dispose();
});

Deno.test("transport: the end of a connection's events is null", async () => {
  const { fake, waker, t, ops } = setup();
  const pc = ops.op_webrtc_pc_create({});
  const next = ops.op_webrtc_pc_next_events(pc);
  fake.push(pc, { type: "last" });
  fake.push(pc, null);
  waker.onWake!(7);
  assertEquals(await next, [{ type: "last" }]);
  assertEquals(await ops.op_webrtc_pc_next_events(pc), null);
  // Unknown handles too.
  assertEquals(await ops.op_webrtc_pc_next_events(1234), null);
  t.dispose();
});

Deno.test("transport: the waker is ref'd only while a ref'd event promise is pending", async () => {
  const { fake, waker, t, ops } = setup();
  const pc = ops.op_webrtc_pc_create({});
  assertEquals(waker.refs, 0);
  const next = ops.op_webrtc_pc_next_events(pc);
  // An op promise is ref'd by default.
  assertEquals(waker.refs, 1);
  assertEquals(t.refCount, 1);
  t.unrefOpPromise(next); // an idle connection: deactivate()
  assertEquals(waker.refs, 0);
  t.unrefOpPromise(next); // idempotent
  assertEquals(waker.refs, 0);
  t.refOpPromise(next); // activate()
  assertEquals(waker.refs, 1);
  fake.push(pc, { type: "y" });
  waker.onWake!(7);
  await next;
  // Settled: nothing keeps the process alive.
  assertEquals(waker.refs, 0);
  assertEquals(t.refCount, 0);
  // Promises the transport didn't make are ignored.
  t.refOpPromise(Promise.resolve());
  assertEquals(waker.refs, 0);
  t.dispose();
});

Deno.test("transport: op_void_async_deferred is a later task; unref'd timers don't hold the process", async () => {
  const { t } = setup();
  const order: string[] = [];
  const p = t.deferred().then(() => order.push("deferred"));
  queueMicrotask(() => order.push("microtask"));
  t.unrefOpPromise(t.deferred()); // must not keep the test alive or throw
  await p;
  assertEquals(order, ["microtask", "deferred"]);
  await tick();
  t.dispose();
});

Deno.test("transport: errors map from negative results and empty strings", () => {
  const { fake, t, ops } = setup();
  ops.op_webrtc_pc_create({});
  fake.results.dcClose = () => fake.fail(-9, "Bad resource ID: connection 4");
  assertThrows(
    () => ops.op_webrtc_dc_close(4, 1),
    Deno.errors.BadResource,
    "Bad resource ID",
  );
  fake.results.pcCreateOffer = () => {
    fake.fail(-4, "RTCPeerConnection is closed");
    return "";
  };
  const e = assertThrows(() =>
    ops.op_webrtc_pc_create_offer(1, false)
  ) as DOMException;
  assertEquals(e.name, "InvalidStateError");
  fake.results.pcCreate = () => fake.fail(-8, "refused by the permission gate");
  assertThrows(() => ops.op_webrtc_pc_create({}), Deno.errors.NotCapable);
  fake.results.dcSend = () => fake.fail(-1, "too big");
  assertThrows(
    () => ops.op_webrtc_dc_send(1, 1, true, new Uint8Array(1)),
    TypeError,
    "too big",
  );
  t.dispose();
});

Deno.test("transport: JSON in and out, byte arrays as number arrays", () => {
  const { fake, t, ops } = setup();
  ops.op_webrtc_pc_create({});
  fake.results.pcCreateDataChannel = '{"channel":3,"id":null}';
  assertEquals(ops.op_webrtc_pc_create_data_channel(1, { label: "a" }), {
    channel: 3,
    id: null,
  });
  assertEquals(fake.calls.at(-1), ["pcCreateDataChannel", 1, '{"label":"a"}']);
  fake.results.pcDescriptions = '{"currentLocal":null}';
  assertEquals(ops.op_webrtc_pc_descriptions(1), { currentLocal: null });
  assertEquals(
    toJson({ publicExponent: new Uint8Array([1, 0, 1]) }),
    '{"publicExponent":[1,0,1]}',
  );
  t.dispose();
});

Deno.test("transport: generate_certificate resolves info or rejects the error", async () => {
  const { fake, t, ops } = setup();
  fake.results.generateCertificate = () =>
    Promise.resolve('{"id":1,"expires":5,"fingerprints":[]}');
  assertEquals(await ops.op_webrtc_generate_certificate({ name: "ECDSA" }, 5), {
    id: 1,
    expires: 5,
    fingerprints: [],
  });
  fake.results.generateCertificate = () =>
    Promise.resolve('{"error":-7,"message":"RSA-PSS is not supported"}');
  const e = await assertRejects(() =>
    ops.op_webrtc_generate_certificate({ name: "x" }, 5)
  );
  assertEquals((e as DOMException).name, "NotSupportedError");
  t.dispose();
});

Deno.test("transport: two-phase sRD / addIceCandidate settle on opdone", async () => {
  const { fake, waker, t, ops } = setup();
  const pc = ops.op_webrtc_pc_create({});
  // 0: done at once (a synchronous gate).
  fake.results.pcSetRemoteDescription = 0;
  assertEquals(
    ops.op_webrtc_pc_set_remote_description(pc, "offer", "v=0"),
    undefined,
  );
  // An operation id: a Promise, keeping the process alive meanwhile.
  fake.results.pcSetRemoteDescription = 4;
  const srd = ops.op_webrtc_pc_set_remote_description(pc, "offer", "v=0");
  fake.results.pcAddIceCandidate = 5;
  const aic = ops.op_webrtc_pc_add_ice_candidate(pc, {
    candidate: "candidate:1",
  });
  assertEquals(waker.refs, 1);
  fake.push(pc, { type: "opdone", op: 4 });
  fake.push(pc, {
    type: "opdone",
    op: 5,
    error: { kind: "NotCapable", message: "refused" },
  });
  waker.onWake!(7);
  assertEquals(await srd, undefined);
  await assertRejects(() => aic, Deno.errors.NotCapable, "refused");
  assertEquals(waker.refs, 0);
  // opdone is the transport's: not delivered as a W3C event.
  const next = ops.op_webrtc_pc_next_events(pc);
  t.unrefOpPromise(next);
  fake.push(pc, { type: "z" });
  waker.onWake!(7);
  assertEquals(await next, [{ type: "z" }]);
  // Still waiting when the connection ends: InvalidStateError.
  fake.results.pcAddIceCandidate = 6;
  const late = ops.op_webrtc_pc_add_ice_candidate(pc, { candidate: "" });
  fake.push(pc, null);
  waker.onWake!(7);
  const e = await assertRejects(() => late);
  assertEquals((e as DOMException).name, "InvalidStateError");
  t.dispose();
});

Deno.test("transport: a dropped two-phase rejection is not an unhandled rejection", async () => {
  const { fake, waker, t, ops } = setup();
  const pc = ops.op_webrtc_pc_create({});
  fake.results.pcSetRemoteDescription = 9;
  ops.op_webrtc_pc_set_remote_description(pc, "offer", "v=0"); // not awaited
  fake.push(pc, {
    type: "opdone",
    op: 9,
    error: { kind: "OperationError", message: "x" },
  });
  waker.onWake!(7);
  await tick(); // an unhandled rejection would fail the test here
  t.dispose();
});

Deno.test("transport: every op is implemented (UNSUPPORTED is empty)", () => {
  assertEquals(Object.keys(UNSUPPORTED), []);
});

Deno.test("transport: a standalone RTCIceTransport's ops and events", async () => {
  const { fake, waker, t, ops } = setup();
  // No engine for a stop before anything was made.
  ops.op_webrtc_ice_stop(1);
  assertEquals(t.engineStarted, false);
  fake.results.iceCreate = 9;
  const ice = ops.op_webrtc_ice_create();
  assertEquals(ice, 9);
  fake.results.iceLocalParameters = '["ufrag","password"]';
  assertEquals(ops.op_webrtc_ice_local_parameters(ice), ["ufrag", "password"]);
  ops.op_webrtc_ice_gather(ice, [], false);
  assertEquals(fake.calls.at(-1), ["iceGather", ice, "[]", false]);
  // A server the permissions refuse: NotCapable before the engine is asked.
  assertThrows(
    () =>
      ops.op_webrtc_ice_gather(ice, [{ urls: ["stun:192.0.2.1:3478"] }], false),
    Deno.errors.NotCapable,
  );
  ops.op_webrtc_ice_start(ice, "u", "p", true);
  assertEquals(fake.calls.at(-1), ["iceStart", ice, "u", "p", true]);
  ops.op_webrtc_ice_add_remote_candidate(
    ice,
    "candidate:1 1 udp 1 1.2.3.4 5 typ host",
  );
  fake.results.iceSelectedPair = "null";
  assertEquals(ops.op_webrtc_ice_selected_pair(ice), null);
  // Events on the transport's handle, then its end.
  const next = ops.op_webrtc_ice_next_events(ice);
  fake.push(ice, { type: "statechange", state: "checking" });
  waker.onWake!(7);
  assertEquals(await next, [{ type: "statechange", state: "checking" }]);
  ops.op_webrtc_ice_stop(ice);
  assertEquals(fake.calls.at(-1), ["iceStop", ice]);
  const end = ops.op_webrtc_ice_next_events(ice);
  fake.push(ice, null);
  waker.onWake!(7);
  assertEquals(await end, null);
  // An error code throws its class.
  fake.results.iceStart = () => fake.fail(-4, "The RTCIceTransport is closed");
  const e = assertThrows(() => ops.op_webrtc_ice_start(ice, "u", "p", true));
  assertEquals((e as DOMException).name, "InvalidStateError");
  t.dispose();
});

Deno.test("transport: media ops pass JSON and bytes, and map results", () => {
  const { fake, t, ops } = setup();
  const pc = ops.op_webrtc_pc_create({});
  fake.results.pcAddTransceiver = 3;
  const init = {
    kind: "audio",
    track: { id: "t", label: "mic" },
    direction: "sendrecv",
    streams: ["s"],
    sendEncodings: [],
    codec: null,
  };
  assertEquals(ops.op_webrtc_pc_add_transceiver(pc, init), 3);
  assertEquals(fake.calls.at(-1), ["pcAddTransceiver", pc, toJson(init)]);
  fake.results.pcTransceivers = '[{"key":3,"kind":"audio","mid":null}]';
  assertEquals(ops.op_webrtc_pc_transceivers(pc), [
    { key: 3, kind: "audio", mid: null },
  ]);
  ops.op_webrtc_pc_attach_track(pc, 3, { id: "t2", label: "" }, ["s2"]);
  assertEquals(fake.calls.at(-1), [
    "pcAttachTrack",
    pc,
    3,
    '{"id":"t2","label":""}',
    '["s2"]',
  ]);
  ops.op_webrtc_sender_set_track_codec(pc, 3, null);
  assertEquals(fake.calls.at(-1), ["senderSetTrackCodec", pc, 3, "null"]);
  ops.op_webrtc_pc_set_negotiation_options(pc, "require", true);
  assertEquals(fake.calls.at(-1), [
    "pcSetNegotiationOptions",
    pc,
    "require",
    true,
  ]);
  // Booleans come back as 1 / 0; bytes go as a Uint8Array.
  fake.results.senderWriteRtp = 1;
  const packet = new Uint16Array([0x8000, 1, 2, 3, 4, 5]);
  assertEquals(ops.op_webrtc_sender_write_rtp(pc, 3, packet), true);
  const sent = fake.calls.at(-1)![3] as Uint8Array;
  assertInstanceOf(sent, Uint8Array);
  assertEquals(sent.byteLength, 12);
  fake.results.senderWriteFrame = 0;
  assertEquals(
    ops.op_webrtc_sender_write_frame(pc, 3, new Uint8Array(4), 20),
    false,
  );
  // write_frame_at's RTP timestamp as an unsigned 32-bit number.
  fake.results.senderWriteFrameAt = 1;
  ops.op_webrtc_sender_write_frame_at(pc, 3, new Uint8Array(1), 20, -1);
  assertEquals(fake.calls.at(-1)![5], 0xffffffff);
  // An error code throws its class.
  fake.results.senderWriteFake = () => fake.fail(-9, "Bad resource ID");
  // BadResource (-9): Deno.errors.BadResource where the runtime has it.
  const bad = assertThrows(() => ops.op_webrtc_sender_write_fake(pc, 3, false));
  assertEquals((bad as Error).name, "BadResource");
  t.dispose();
});

Deno.test("transport: a fake frame's JSON gets its bytes as data", () => {
  const { fake, t, ops } = setup();
  const pc = ops.op_webrtc_pc_create({});
  const json = new TextEncoder().encode(
    '{"data":null,"durationMs":20,"keyFrame":true,"info":{"rtpTimestamp":960}}',
  );
  const bytes = new Uint8Array(4 + json.byteLength + 3);
  new DataView(bytes.buffer).setUint32(0, json.byteLength, true);
  bytes.set(json, 4);
  bytes.set([7, 8, 9], 4 + json.byteLength);
  fake.results.senderFakeFrame = bytes;
  const frame = ops.op_webrtc_sender_fake_frame(pc, 3, false);
  assertEquals(frame.durationMs, 20);
  assertEquals(frame.info.rtpTimestamp, 960);
  assertEquals(Array.from(frame.data), [7, 8, 9]);
  // No frame yet: null.
  const none = new Uint8Array(8);
  new DataView(none.buffer).setUint32(0, 4, true);
  none.set(new TextEncoder().encode("null"), 4);
  fake.results.senderFakeFrame = none;
  assertEquals(ops.op_webrtc_sender_fake_frame(pc, 3, false), null);
  // An error: null from the engine, the last error thrown.
  fake.results.senderFakeFrame = () => {
    fake.fail(-4, "closed");
    return null;
  };
  const e = assertThrows(() => ops.op_webrtc_sender_fake_frame(pc, 3, false));
  assertEquals((e as DOMException).name, "InvalidStateError");
  assertThrows(() => decodeJsonAndBytes(new Uint8Array([9, 0, 0, 0, 1])));
  t.dispose();
});

Deno.test("transport: every op the factories name exists", async () => {
  const header = await Deno.readTextFile(
    new URL("../vendor/01_webrtc.js", import.meta.url),
  );
  const block = header.slice(
    header.indexOf("// `transport` is"),
    header.indexOf("// `env` is"),
  );
  const list = block.slice(block.indexOf("The 62:") + 7).replace(
    /\/\/\s*/g,
    "",
  );
  const names = list.split(/[,.\s]+/).filter(Boolean);
  assertEquals(names.length, 62);
  const { t, ops } = setup();
  for (const name of names) {
    assertEquals(typeof ops[`op_webrtc_${name}`], "function", name);
  }
  t.dispose();
});

Deno.test("transport: a poisoned engine fails the first op with its error", () => {
  const fake = new FakeEngine();
  fake.poisoned = true;
  fake.lastCode = -10;
  fake.lastMessage = "could not start the engine thread";
  const t = createFfiTransport({
    createEngine: () => fake.asEngine(),
    gate: NO_GATE,
    createWaker: () => new FakeWaker(),
  });
  const e = assertThrows(() =>
    t.transport.op_webrtc_pc_create({})
  ) as DOMException;
  assertEquals(e.name, "OperationError");
  assert(fake.disposed);
});

Deno.test("transport: a malformed batch is reported, never thrown from the waker", () => {
  const { fake, waker, t, ops, reported } = setup();
  ops.op_webrtc_pc_create({});
  fake.drain = () => new Uint8Array([5, 0, 0, 0]);
  waker.onWake!(7);
  assertEquals(reported.length, 1);
  t.dispose();
});

Deno.test("transport: dispose ends pending promises and unrefs the waker", async () => {
  const { fake, waker, t, ops } = setup();
  const pc = ops.op_webrtc_pc_create({});
  const next = ops.op_webrtc_pc_next_events(pc);
  assertEquals(waker.refs, 1);
  t.dispose();
  assertEquals(await next, null);
  assertEquals(waker.refs, 0);
  assert(fake.calls.some((c) => c[0] === "clearWaker"));
  assert(fake.disposed);
  assertThrows(() => ops.op_webrtc_pc_create({}), DOMException, "disposed");
});

Deno.test("transport: poll mode drains without a waker", async () => {
  const { fake, t, ops } = setup({ poll: true });
  const pc = ops.op_webrtc_pc_create({});
  assert(!fake.calls.some((c) => c[0] === "setWaker"));
  const next = ops.op_webrtc_pc_next_events(pc);
  fake.push(pc, { type: "polled" });
  assertEquals(await next, [{ type: "polled" }]);
  t.dispose();
});

Deno.test("transport: a failing gateAttach fails the first op, before any connection", () => {
  const { fake, ops } = setup();
  fake.results.gateAttach = () => fake.fail(-10, "engine poisoned");
  const e = assertThrows(() => ops.op_webrtc_pc_create({})) as DOMException;
  assertEquals(e.name, "OperationError");
  assert(!fake.calls.some((c) => c[0] === "pcCreate"));
  assert(fake.disposed);
});

Deno.test("transport: pc_close rejects waiting operations at once", async () => {
  const { fake, waker, t, ops } = setup();
  const pc = ops.op_webrtc_pc_create({});
  fake.results.pcAddIceCandidate = 3;
  const op = ops.op_webrtc_pc_add_ice_candidate(pc, { candidate: "x" });
  assertEquals(waker.refs, 1);
  ops.op_webrtc_pc_close(pc);
  const e = await assertRejects(() => op);
  assertEquals((e as DOMException).name, "InvalidStateError");
  assertEquals(waker.refs, 0);
  // The engine's own opdone for it later is ignored.
  fake.push(pc, {
    type: "opdone",
    op: 3,
    error: { kind: "InvalidStateError", message: "closed" },
  });
  waker.onWake!(7);
  t.dispose();
});

Deno.test("transport: a negative sRD result is a synchronous rejection", () => {
  const { fake, t, ops } = setup();
  const pc = ops.op_webrtc_pc_create({});
  fake.results.pcSetRemoteDescription = () => fake.fail(-1, "invalid type");
  assertThrows(
    () => ops.op_webrtc_pc_set_remote_description(pc, "bogus", ""),
    TypeError,
    "invalid type",
  );
  t.dispose();
});

Deno.test("transport: ICE servers are checked against the permissions before pcCreate", () => {
  const fake = new FakeEngine();
  const asked: unknown[] = [];
  const t = createFfiTransport({
    createEngine: () => fake.asEngine(),
    createWaker: () => new FakeWaker(),
    gate: {
      decide: (r) => {
        asked.push([r.kind, r.proto, r.host, r.port]);
        return r.host === "stun.ok.example"
          ? { allow: true, state: "granted" }
          : { allow: false, state: "prompt" };
      },
    },
  });
  // deno-lint-ignore no-explicit-any
  const ops = t.transport as any;
  ops.op_webrtc_pc_create({ iceServers: [{ urls: ["stun:stun.ok.example"] }] });
  assertEquals(asked, [["iceServer", "udp", "stun.ok.example", 3478]]);
  const before = fake.calls.filter((c) => c[0] === "pcCreate").length;
  assertThrows(
    () =>
      ops.op_webrtc_pc_create({
        iceServers: [{ urls: ["stun:stun.ok.example", "turns:[2001:db8::1]"] }],
      }),
    Deno.errors.NotCapable,
    "[2001:db8::1]:5349",
  );
  assertEquals(fake.calls.filter((c) => c[0] === "pcCreate").length, before);
  assertThrows(
    () =>
      ops.op_webrtc_pc_set_ice_servers(1, {
        iceServers: [{ urls: "turn:relay.example:3479?transport=tcp" }],
      }),
    Deno.errors.NotCapable,
  );
  assertEquals(asked.at(-1), ["iceServer", "tcp", "relay.example", 3479]);
  // A URL that doesn't parse is the engine's SyntaxError: no check here.
  asked.length = 0;
  ops.op_webrtc_pc_create({ iceServers: [{ urls: ["http://nope"] }] });
  assertEquals(asked, []);
  t.dispose();
});

Deno.test("transport: ICE server URL parsing", () => {
  assertEquals(parseIceServerUrl("stun:example.org"), {
    url: "stun:example.org",
    proto: "udp",
    host: "example.org",
    port: 3478,
  });
  assertEquals(parseIceServerUrl("stuns:example.org:443")?.port, 443);
  assertEquals(parseIceServerUrl("stuns:example.org:443")?.proto, "tls");
  assertEquals(parseIceServerUrl("turn:[::1]:9?transport=udp")?.host, "::1");
  assertEquals(parseIceServerUrl("turn:a@b"), null);
  assertEquals(parseIceServerUrl("stun:a:b:c"), null);
  assertEquals(parseIceServerUrl("stun:a:70000"), null);
  assertEquals(parseIceServerUrl("https://x"), null);
});

Deno.test("transport: networks are created asynchronously; the sync op is NotSupported", async () => {
  const { fake, t, ops } = setup();
  const e = assertThrows(() =>
    ops.op_webrtc_network_create({ port: 0 })
  ) as DOMException;
  assertEquals(e.name, "NotSupportedError");
  assert(!fake.calls.some((c) => c[0] === "networkCreate"));
  assertEquals(await t.createNetwork({ port: 0 }), 40);
  assertEquals(fake.calls.at(-1), ["networkCreate", '{"port":0}']);
  fake.results.networkCreate = () =>
    Promise.resolve('{"error":-8,"message":"refused"}');
  await assertRejects(
    () => t.createNetwork({}),
    Deno.errors.NotCapable,
    "refused",
  );
  t.dispose();
});
