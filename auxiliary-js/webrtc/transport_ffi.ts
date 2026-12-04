// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// Front end B's `transport`: the WebRTC ops the shared W3C factories call
// (their names and signatures: the header comment of vendor/01_webrtc.js),
// implemented over rtci-ffi's `Engine`.
//
// - Calls: one synchronous FFI call per op; structured arguments go as
//   JSON, results come back as JSON; a negative number or an empty string
//   is an error, thrown as front end A's class (errors.ts).
// - Events: the engine calls a thread-safe callback (the waker) when events
//   are queued, or JavaScript polls it (`wake: "poll"`, the only way under a
//   path-scoped `--allow-ffi`); it drains them (events.ts), answers the gate's
//   requests (handle 0, gate.ts) and resolves each connection's
//   `pc_next_events` promise with its batch.
// - Keeping the process alive: the factories `refOpPromise` /
//   `unrefOpPromise` their pending event promises (an idle connection must
//   not keep the process alive, an open one must). The waker callback is
//   ref'd exactly while one of those promises (or a two-phase operation) is
//   pending and ref'd, as front end A's op promises keep the event loop.
// - Two-phase operations (rtci-host's async gate): `pc_set_remote_description`
//   and `pc_add_ice_candidate` return 0 (done) or an operation id whose
//   outcome is a later `{"type":"opdone","op":N,"error"?}` event; the op then
//   returns a Promise settled by that event.
// - Ops rtci-ffi doesn't have yet throw NotSupportedError (UNSUPPORTED).

import { decodeBatch, ENGINE_HANDLE } from "./events.ts";
import {
  defaultErrorClasses,
  type ErrorClasses,
  INVALID_STATE_ERROR,
  mapError,
  mapErrorKind,
  NOT_CAPABLE,
  notSupported,
  OPERATION_ERROR,
} from "./errors.ts";
import { type Gate, isGateRequest, netHost } from "./gate.ts";

export interface IceServerTarget {
  url: string;
  proto: "udp" | "tcp" | "tls";
  host: string;
  port: number;
}

/** An ICE server URL's host and port (RFC 7064 / 7065, the defaults
 * rtci-host uses: 3478, 5349 for `stuns:` / `turns:`), or `null` when it
 * doesn't parse. */
export function parseIceServerUrl(url: string): IceServerTarget | null {
  const m = /^(stuns?|turns?):([^?]*)(?:\?(.*))?$/i.exec(url);
  if (m === null) return null;
  const scheme = m[1].toLowerCase();
  const address = m[2];
  if (address === "" || /[@/\\]/.test(address)) return null;
  let host: string;
  let portText: string | undefined;
  if (address.startsWith("[")) {
    const end = address.indexOf("]");
    if (end < 0) return null;
    host = address.slice(1, end);
    const rest = address.slice(end + 1);
    if (rest !== "" && !rest.startsWith(":")) return null;
    portText = rest === "" ? undefined : rest.slice(1);
  } else {
    const parts = address.split(":");
    if (parts.length > 2) return null;
    host = parts[0];
    portText = parts[1];
  }
  const tls = scheme === "stuns" || scheme === "turns";
  let port = tls ? 5349 : 3478;
  if (portText !== undefined) {
    if (!/^\d{1,5}$/.test(portText)) return null;
    port = Number(portText);
    if (port === 0 || port > 65535) return null;
  }
  if (host === "") return null;
  const transport = /(?:^|&)transport=(udp|tcp)(?:&|$)/i.exec(m[3] ?? "")?.[1]
    ?.toLowerCase();
  const proto = tls ? "tls" : transport === "tcp" ? "tcp" : "udp";
  return { url, proto, host, port };
}

/** What the transport uses of the generated `Engine` class (tests pass a
 * fake). */
export interface EngineLike {
  id(): number;
  isPoisoned(): boolean;
  lastError(): string;
  lastErrorCode(): number;
  setWaker(pointer: never): void;
  clearWaker(): void;
  drain(maxBytes: number): Uint8Array;
  pending(): number;
  wait(timeoutMs: number): Promise<number>;
  gateAttach(): number;
  gateAnswer(ticket: number, allow: boolean, state: string): number;
  capabilities(kind: string, sender: boolean): string;
  certificateDrop(id: number): void;
  certificateFromPem(pem: string): string;
  certificateToPem(id: number): string;
  dcClose(pc: number, channel: number): number;
  dcId(pc: number, channel: number): number;
  dcSend(
    pc: number,
    channel: number,
    text: boolean,
    data: Uint8Array<ArrayBuffer>,
  ): number;
  dcSetLowThreshold(pc: number, channel: number, threshold: number): number;
  fakeMediaDevices(): boolean;
  generateCertificate(algorithm: string, expiresAtMs: number): Promise<string>;
  networkAddresses(network: number): string;
  networkClose(network: number): number;
  networkCreate(options: string): Promise<string>;
  networkTcpAddresses(network: number): string;
  pcAddIceCandidate(pc: number, candidate: string): number;
  pcClose(pc: number): number;
  pcCreate(config: string): number;
  pcCreateAnswer(pc: number): string;
  pcCreateDataChannel(pc: number, init: string): string;
  pcCreateOffer(pc: number, iceRestart: boolean): string;
  pcDescriptions(pc: number): string;
  pcGetStats(
    pc: number,
    key: number,
    selected: boolean,
    sender: boolean,
  ): string;
  pcIceSelectedPair(pc: number): string;
  pcSelectedPair(pc: number): string;
  pcSetIceServers(pc: number, config: string): number;
  pcSetLocalDescription(pc: number, kind: string, sdp: string): number;
  pcSetRemoteDescription(pc: number, kind: string, sdp: string): number;
  setLogLevel(level: string): number;
  // Media (B3): structured arguments as JSON, as the other calls.
  pcAddTransceiver(pc: number, arg: string): number;
  pcAttachTrack(
    pc: number,
    key: number,
    track: string,
    streams: string,
  ): number;
  pcTransceivers(pc: number): string;
  pcSetNegotiationOptions(
    pc: number,
    rtpHeaderEncryptionPolicy: string,
    alwaysNegotiateDataChannels: boolean,
  ): number;
  transceiverSetDirection(pc: number, key: number, direction: string): number;
  transceiverStop(pc: number, key: number): number;
  transceiverSetCodecPreferences(
    pc: number,
    key: number,
    codecs: string,
  ): number;
  transceiverSetHeaderExtensions(pc: number, key: number, uris: string): number;
  senderSetTrackCodec(pc: number, key: number, codec: string): number;
  senderSetPaused(pc: number, key: number, paused: boolean): number;
  senderSetStreams(pc: number, key: number, streams: string): number;
  senderParameters(pc: number, key: number): string;
  receiverParameters(pc: number, key: number): string;
  receiverSources(pc: number, key: number, contributing: boolean): string;
  senderWriteRtp(
    pc: number,
    key: number,
    data: Uint8Array<ArrayBuffer>,
  ): number;
  senderWriteFrame(
    pc: number,
    key: number,
    data: Uint8Array<ArrayBuffer>,
    durationMs: number,
  ): number;
  senderWriteFrameAt(
    pc: number,
    key: number,
    data: Uint8Array<ArrayBuffer>,
    durationMs: number,
    rtpTimestamp: number,
  ): number;
  senderWriteFake(pc: number, key: number, stereo: boolean): number;
  /** `u32 jsonLen`, the JSON, the frame's bytes; `null` on error. */
  senderFakeFrame(
    pc: number,
    key: number,
    stereo: boolean,
  ): Uint8Array<ArrayBuffer> | null;
  receiverTransform(pc: number, key: number, on: boolean): number;
  receiverReadRtp(pc: number, key: number, on: boolean): number;
  receiverReadFrames(pc: number, key: number, on: boolean): number;
  receiverMuted(pc: number, key: number, generation: number): number;
  senderSendDtmf(
    pc: number,
    key: number,
    event: number,
    durationMs: number,
  ): number;
  receiverRequestKeyFrame(pc: number, key: number): number;
  // A standalone RTCIceTransport (its events come on its handle).
  iceCreate(): number;
  iceLocalParameters(ice: number): string;
  iceGather(ice: number, servers: string, relayOnly: boolean): number;
  iceStart(
    ice: number,
    ufrag: string,
    pwd: string,
    controlling: boolean,
  ): number;
  iceAddRemoteCandidate(ice: number, candidate: string): number;
  iceSelectedPair(ice: number): string;
  iceStop(ice: number): number;
  [Symbol.dispose](): void;
}

/** A result of `u32 jsonLen` (little-endian), JSON, then a payload: the
 * JSON with its `data` set to the payload (`null` JSON stays `null`). */
export function decodeJsonAndBytes(bytes: Uint8Array): unknown {
  if (bytes.byteLength < 4) {
    throw new TypeError("rtci-ffi sent a truncated result");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const len = view.getUint32(0, true);
  if (4 + len > bytes.byteLength) {
    throw new TypeError("rtci-ffi sent a truncated result");
  }
  const value = JSON.parse(
    new TextDecoder().decode(bytes.subarray(4, 4 + len)),
  );
  if (value !== null && typeof value === "object" && "data" in value) {
    value.data = bytes.subarray(4 + len);
  }
  return value;
}

/** A byte argument as the `Uint8Array` rtci-ffi takes (no copy for one). */
function u8(data: ArrayBufferView): Uint8Array<ArrayBuffer> {
  return (data instanceof Uint8Array ? data : new Uint8Array(
    data.buffer,
    data.byteOffset,
    data.byteLength,
  )) as Uint8Array<ArrayBuffer>;
}

/** The waker: a thread-safe callback's pointer, ref'd while the process
 * must stay alive for events. */
export interface WakerLike {
  pointer: unknown;
  ref(): void;
  unref(): void;
}

export type WakerFactory = (onWake: (engineId: number) => void) => WakerLike;

// The callbacks are never closed (rtci-ffi: a call may be in flight on the
// notifier thread after `clearWaker`) and kept reachable here, unref'd.
const retainedWakers: WakerLike[] = [];

/** `Deno.UnsafeCallback.threadSafe` over `(u32) -> void`. */
export const threadSafeWaker: WakerFactory = (onWake) => {
  const callback = Deno.UnsafeCallback.threadSafe(
    { parameters: ["u32"], result: "void" } as const,
    (id: number) => onWake(id),
  );
  // threadSafe() returns it ref'd; it is ref'd only while events are awaited.
  callback.unref();
  const waker: WakerLike = {
    pointer: callback.pointer,
    ref: () => void callback.ref(),
    unref: () => void callback.unref(),
  };
  retainedWakers.push(waker);
  return waker;
};

export interface FfiTransportOptions {
  /** Makes the engine (called once, on the first op that needs it). */
  createEngine: () => EngineLike;
  gate: Gate;
  /** `"thread-safe"` (default): the engine wakes JavaScript through a
   * thread-safe callback, which needs a bare `--allow-ffi`. `"poll"`:
   * JavaScript polls (`Engine.wait` while events are awaited, an unref'd
   * timer otherwise): under a path-scoped `--allow-ffi=<library>`, on a
   * runtime whose thread-safe callbacks misbehave, and for the benchmarks.
   * (`mod.ts`'s `resolveWake` picks one.) */
  wake?: "thread-safe" | "poll";
  createWaker?: WakerFactory;
  /** The most bytes one drain takes (default 4 MiB; 0: everything). */
  maxDrainBytes?: number;
  /** The idle poll interval in `"poll"` mode (default 50 ms). */
  pollIntervalMs?: number;
  errors?: ErrorClasses;
  reportError?: (error: unknown) => void;
}

interface Waiter {
  promise: Promise<unknown[] | null>;
  resolve: (events: unknown[] | null) => void;
  refed: boolean;
}

interface Operation {
  resolve: () => void;
  reject: (error: Error) => void;
}

interface HandleState {
  queue: unknown[];
  waiter: Waiter | null;
  ended: boolean;
  ops: Map<number, Operation>;
}

type TimerId = ReturnType<typeof setTimeout>;

type Tracked =
  | { kind: "events"; handle: number }
  | { kind: "timer"; id: TimerId };

const noop = () => {};

/** Encodes an op's structured argument; byte arrays become number arrays
 * (serde's `Vec<u8>`), as front end A's serde_v8 takes them. */
export function toJson(value: unknown): string {
  return JSON.stringify(value ?? null, (_key, v) => {
    if (ArrayBuffer.isView(v)) {
      return Array.from(new Uint8Array(v.buffer, v.byteOffset, v.byteLength));
    }
    if (v instanceof ArrayBuffer) return Array.from(new Uint8Array(v));
    return v;
  });
}

/** The ops rtci-ffi doesn't have: op name -> what and the plan step that
 * adds it (none left; kept for a future op the factories gain first). */
export const UNSUPPORTED: Readonly<
  Record<string, { what: string; step: string }>
> = Object.freeze({});

export function createFfiTransport(options: FfiTransportOptions) {
  const classes = options.errors ?? defaultErrorClasses();
  const report = options.reportError ??
    ((error: unknown) => globalThis.reportError(error));
  const maxDrainBytes = options.maxDrainBytes ?? 4 * 1024 * 1024;
  const pollMode = options.wake === "poll";
  const pollIntervalMs = options.pollIntervalMs ?? 50;

  let engine: EngineLike | null = null;
  let waker: WakerLike | null = null;
  let wakerRefed = false;
  let disposed = false;

  const handles = new Map<number, HandleState>();
  const tracked = new WeakMap<Promise<unknown>, Tracked>();
  /** Pending, ref'd event promises plus pending two-phase operations. */
  let refCount = 0;

  // --- The engine ---------------------------------------------------------

  function getEngine(): EngineLike {
    if (engine !== null) return engine;
    if (disposed) {
      throw new classes.DOMException(
        "the WebRTC engine was disposed",
        "InvalidStateError",
      );
    }
    const e = options.createEngine();
    if (e.isPoisoned()) {
      const error = mapError(e.lastErrorCode(), e.lastError(), classes);
      try {
        e[Symbol.dispose]();
      } catch {
        // Already failed.
      }
      throw error;
    }
    // Attached before any connection exists: the engine refuses pcCreate
    // until then (a connection asks for the interface list as it is made).
    const attached = e.gateAttach();
    if (typeof attached === "number" && attached < 0) {
      const error = mapError(attached, e.lastError(), classes);
      try {
        e[Symbol.dispose]();
      } catch {
        // Already failed.
      }
      throw error;
    }
    engine = e;
    if (!pollMode) {
      waker = (options.createWaker ?? threadSafeWaker)(onWake);
      e.setWaker(waker.pointer as never);
    }
    updateRef();
    return e;
  }

  function errorFrom(code: number): Error {
    return mapError(code, engine?.lastError() ?? "", classes);
  }

  /** A numeric result: negative is an error code. */
  function num(result: number): number {
    if (result < 0) throw errorFrom(result);
    return result;
  }

  /** A string result: empty is an error (the thread's last error). */
  function str(result: string): string {
    if (result === "") {
      const code = engine?.lastErrorCode() ?? 0;
      throw errorFrom(code < 0 ? code : OPERATION_ERROR);
    }
    return result;
  }

  const json = (result: string): unknown => JSON.parse(str(result));

  function handleState(handle: number): HandleState {
    let state = handles.get(handle);
    if (state === undefined) {
      state = { queue: [], waiter: null, ended: false, ops: new Map() };
      handles.set(handle, state);
    }
    return state;
  }

  // --- Keeping the process alive ------------------------------------------

  function updateRef() {
    const want = refCount > 0 && !disposed;
    if (pollMode) {
      schedulePoll();
      return;
    }
    if (waker === null || want === wakerRefed) return;
    wakerRefed = want;
    if (want) waker.ref();
    else waker.unref();
  }

  function refOpPromise(promise: Promise<unknown>) {
    const info = tracked.get(promise);
    if (info === undefined) return;
    if (info.kind === "timer") {
      Deno.refTimer(info.id);
      return;
    }
    const waiter = handles.get(info.handle)?.waiter;
    if (waiter?.promise !== promise || waiter.refed) return;
    waiter.refed = true;
    refCount++;
    updateRef();
  }

  function unrefOpPromise(promise: Promise<unknown>) {
    const info = tracked.get(promise);
    if (info === undefined) return;
    if (info.kind === "timer") {
      Deno.unrefTimer(info.id);
      return;
    }
    const waiter = handles.get(info.handle)?.waiter;
    if (waiter?.promise !== promise || !waiter.refed) return;
    waiter.refed = false;
    refCount--;
    updateRef();
  }

  /** `op_void_async_deferred`: settled on a later turn of the event loop
   * (a timer; ref'd until `unrefOpPromise`). */
  function deferred(): Promise<void> {
    let id!: TimerId;
    const promise = new Promise<void>((resolve) => {
      id = setTimeout(resolve, 0);
    });
    tracked.set(promise, { kind: "timer", id });
    return promise;
  }

  // --- Events -------------------------------------------------------------

  function settleWaiter(state: HandleState, handle: number) {
    const waiter = state.waiter;
    if (waiter === null) return;
    if (state.queue.length > 0) {
      const batch = state.queue;
      state.queue = [];
      state.waiter = null;
      if (waiter.refed) refCount--;
      waiter.resolve(batch);
    } else if (state.ended) {
      state.waiter = null;
      if (waiter.refed) refCount--;
      handles.delete(handle);
      waiter.resolve(null);
    }
  }

  function endOperations(state: HandleState) {
    for (const op of state.ops.values()) {
      refCount--;
      op.reject(
        mapError(
          INVALID_STATE_ERROR,
          "The RTCPeerConnection closed before the operation finished",
          classes,
        ),
      );
    }
    state.ops.clear();
  }

  function answerGate(event: Record<string, unknown>) {
    if (!isGateRequest(event)) return;
    let answer = { allow: false, state: "denied" };
    try {
      answer = options.gate.decide(event);
    } catch {
      // Deny.
    }
    try {
      // -9: nothing waits for the ticket any more (late or duplicate).
      engine?.gateAnswer(event.ticket, answer.allow, answer.state);
    } catch (error) {
      report(error);
    }
  }

  /** Takes one batch and delivers it. */
  function drainOnce(): number {
    if (engine === null || disposed) return 0;
    const records = decodeBatch(engine.drain(maxDrainBytes));
    const touched = new Set<number>();
    for (const { handle, event } of records) {
      if (handle === ENGINE_HANDLE) {
        if (event !== null) answerGate(event);
        continue;
      }
      const state = handleState(handle);
      touched.add(handle);
      if (event === null) {
        state.ended = true;
        endOperations(state);
      } else if (event.type === "opdone" && typeof event.op === "number") {
        const op = state.ops.get(event.op);
        if (op !== undefined) {
          state.ops.delete(event.op);
          refCount--;
          if (event.error === undefined || event.error === null) op.resolve();
          else op.reject(mapErrorKind(event.error, classes));
        }
      } else {
        state.queue.push(event);
      }
    }
    for (const handle of touched) {
      const state = handles.get(handle);
      if (state !== undefined) settleWaiter(state, handle);
    }
    updateRef();
    return records.length;
  }

  /** The waker: runs on JavaScript's thread; never throws. */
  function onWake(_engineId: number) {
    try {
      drainOnce();
    } catch (error) {
      report(error);
    }
  }

  // --- Poll mode ----------------------------------------------------------

  let pollTimer: TimerId | null = null;
  let waiting = false;

  function schedulePoll() {
    if (!pollMode || engine === null || disposed) return;
    if (refCount > 0) {
      // Events are awaited: block a pool thread in `wait` (its pending
      // promise keeps the process alive, as it should now).
      if (pollTimer !== null) {
        clearTimeout(pollTimer);
        pollTimer = null;
      }
      if (waiting) return;
      waiting = true;
      engine.wait(pollIntervalMs).then((count) => {
        waiting = false;
        if (count > 0) onWake(0);
        schedulePoll();
      }, (error) => {
        waiting = false;
        report(error);
      });
    } else if (pollTimer === null && !waiting) {
      // Idle: an unref'd timer, so the process can exit.
      const timer = setTimeout(() => {
        pollTimer = null;
        try {
          if (engine !== null && engine.pending() > 0) onWake(0);
        } catch (error) {
          report(error);
        }
        schedulePoll();
      }, pollIntervalMs);
      Deno.unrefTimer(timer);
      pollTimer = timer;
    }
  }

  // --- Two-phase operations -----------------------------------------------

  /** 0: done. Positive: an operation id, settled by its `opdone` event. */
  function twoPhase(pc: number, result: number): Promise<void> | undefined {
    num(result);
    if (result === 0) return undefined;
    const state = handleState(pc);
    let op!: Operation;
    const promise = new Promise<void>((resolve, reject) => {
      op = { resolve, reject };
    });
    // Handled here too, so a caller that doesn't await it (the factories
    // before they await these ops) never sees an unhandled rejection; a
    // caller that awaits it still gets the rejection.
    promise.then(undefined, noop);
    if (state.ended) {
      op.reject(
        mapError(
          INVALID_STATE_ERROR,
          "The RTCPeerConnection is closed",
          classes,
        ),
      );
      return promise;
    }
    state.ops.set(result, op);
    refCount++;
    updateRef();
    return promise;
  }

  // --- The ops ------------------------------------------------------------

  const unsupported: Record<string, () => never> = {};
  for (const [name, { what, step }] of Object.entries(UNSUPPORTED)) {
    unsupported[`op_webrtc_${name}`] = () => {
      throw notSupported(classes, what, step);
    };
  }

  const opsA = {
    ...unsupported,

    op_webrtc_capabilities(kind: string, sender: boolean) {
      return json(getEngine().capabilities(kind, sender));
    },
    op_webrtc_certificate_drop(id: number) {
      // From a FinalizationRegistry: never throws, never starts an engine.
      try {
        engine?.certificateDrop(id);
      } catch {
        // Gone with the engine.
      }
    },
    op_webrtc_certificate_from_pem(pem: string) {
      return json(getEngine().certificateFromPem(pem));
    },
    op_webrtc_certificate_to_pem(id: number) {
      return str(getEngine().certificateToPem(id));
    },
    op_webrtc_dc_close(pc: number, channel: number) {
      num(getEngine().dcClose(pc, channel));
    },
    op_webrtc_dc_id(pc: number, channel: number) {
      return getEngine().dcId(pc, channel);
    },
    op_webrtc_dc_send(
      pc: number,
      channel: number,
      text: boolean,
      data: Uint8Array<ArrayBuffer>,
    ) {
      return num(getEngine().dcSend(pc, channel, text, data));
    },
    op_webrtc_dc_set_low_threshold(
      pc: number,
      channel: number,
      threshold: number,
    ) {
      num(getEngine().dcSetLowThreshold(pc, channel, threshold));
    },
    op_webrtc_fake_media_devices() {
      return getEngine().fakeMediaDevices();
    },
    op_webrtc_generate_certificate(algorithm: unknown, expiresAtMs: number) {
      let pending: Promise<string>;
      try {
        pending = getEngine().generateCertificate(
          toJson(algorithm),
          expiresAtMs,
        );
      } catch (error) {
        return Promise.reject(error);
      }
      return pending.then((text) => {
        const value = JSON.parse(text);
        if (typeof value?.error === "number") {
          throw mapError(value.error, String(value.message ?? ""), classes);
        }
        return value;
      });
    },
    op_webrtc_network_addresses(network: number) {
      return json(getEngine().networkAddresses(network));
    },
    op_webrtc_network_close(network: number) {
      num(getEngine().networkClose(network));
    },
    op_webrtc_network_create(_options: unknown): number {
      // The engine creates a network asynchronously (each bind waits for
      // the gate) and the factory's `createNetwork` is synchronous: it needs
      // the factory to await `createNetwork` below (see the README).
      throw notSupported(
        classes,
        "Deno.webrtc.createNetwork (asynchronous in rtci-ffi; the shared factory doesn't await it yet)",
        "B2 follow-up",
      );
    },
    op_webrtc_network_tcp_addresses(network: number) {
      return json(getEngine().networkTcpAddresses(network));
    },
    op_webrtc_pc_add_ice_candidate(pc: number, candidate: unknown) {
      return twoPhase(
        pc,
        getEngine().pcAddIceCandidate(pc, toJson(candidate)),
      );
    },
    op_webrtc_pc_close(pc: number) {
      if (engine === null) return;
      num(engine.pcClose(pc));
      // Operations still waiting: InvalidStateError now (an `opdone` the
      // engine sends for them later finds nothing to settle).
      const state = handles.get(pc);
      if (state !== undefined) {
        endOperations(state);
        updateRef();
      }
    },
    op_webrtc_pc_create(config: unknown) {
      checkIceServers(config);
      const handle = num(getEngine().pcCreate(toJson(config)));
      handleState(handle);
      return handle;
    },
    op_webrtc_pc_create_answer(pc: number) {
      return str(getEngine().pcCreateAnswer(pc));
    },
    op_webrtc_pc_create_data_channel(pc: number, init: unknown) {
      return json(getEngine().pcCreateDataChannel(pc, toJson(init)));
    },
    op_webrtc_pc_create_offer(pc: number, iceRestart: boolean) {
      return str(getEngine().pcCreateOffer(pc, iceRestart));
    },
    op_webrtc_pc_descriptions(pc: number) {
      return json(getEngine().pcDescriptions(pc));
    },
    op_webrtc_pc_get_stats(
      pc: number,
      key: number,
      selected: boolean,
      sender: boolean,
    ) {
      return json(getEngine().pcGetStats(pc, key, selected, sender));
    },
    op_webrtc_pc_ice_selected_pair(pc: number) {
      return json(getEngine().pcIceSelectedPair(pc));
    },
    op_webrtc_pc_next_events(pc: number): Promise<unknown[] | null> {
      return nextEvents(pc);
    },

    // --- RTCIceTransport (standalone) ---------------------------------------
    op_webrtc_ice_create() {
      const handle = num(getEngine().iceCreate());
      handleState(handle);
      return handle;
    },
    op_webrtc_ice_local_parameters(ice: number) {
      return json(getEngine().iceLocalParameters(ice));
    },
    op_webrtc_ice_gather(ice: number, servers: unknown, relayOnly: boolean) {
      // NotCapable for a refused server, as the built-in op (checkIceServers).
      checkIceServers({ iceServers: servers });
      num(getEngine().iceGather(ice, toJson(servers ?? []), relayOnly));
    },
    op_webrtc_ice_start(
      ice: number,
      ufrag: string,
      pwd: string,
      controlling: boolean,
    ) {
      num(getEngine().iceStart(ice, ufrag, pwd, controlling));
    },
    op_webrtc_ice_add_remote_candidate(ice: number, candidate: string) {
      num(getEngine().iceAddRemoteCandidate(ice, candidate));
    },
    op_webrtc_ice_selected_pair(ice: number) {
      return json(getEngine().iceSelectedPair(ice));
    },
    op_webrtc_ice_stop(ice: number) {
      if (engine === null) return;
      num(engine.iceStop(ice));
    },
    op_webrtc_ice_next_events(ice: number): Promise<unknown[] | null> {
      return nextEvents(ice);
    },
  };

  /** A connection's or ICE transport's next batch of events (`null` once it
   * ended), ref'd as an op promise is until the factory unrefs it. */
  function nextEvents(pc: number): Promise<unknown[] | null> {
    const state = handles.get(pc);
    if (state === undefined) return Promise.resolve(null);
    if (state.queue.length > 0) {
      const batch = state.queue;
      state.queue = [];
      return Promise.resolve(batch);
    }
    if (state.ended) {
      handles.delete(pc);
      return Promise.resolve(null);
    }
    if (state.waiter !== null) return state.waiter.promise;
    let resolve!: (events: unknown[] | null) => void;
    const promise = new Promise<unknown[] | null>((r) => {
      resolve = r;
    });
    // Ref'd, as an op promise is, until the factory unrefs it.
    state.waiter = { promise, resolve, refed: true };
    tracked.set(promise, { kind: "events", handle: pc });
    refCount++;
    updateRef();
    return promise;
  }

  const opsB = {
    op_webrtc_pc_selected_pair(pc: number) {
      return json(getEngine().pcSelectedPair(pc));
    },
    op_webrtc_pc_set_ice_servers(pc: number, config: unknown) {
      checkIceServers(config);
      num(getEngine().pcSetIceServers(pc, toJson(config)));
    },
    op_webrtc_pc_set_local_description(pc: number, kind: string, sdp: string) {
      num(getEngine().pcSetLocalDescription(pc, kind, sdp));
    },
    // wpt100:hdrext
    op_webrtc_pc_set_negotiation_options(
      pc: number,
      rtpHeaderEncryptionPolicy: string,
      alwaysNegotiateDataChannels: boolean,
    ) {
      num(
        getEngine().pcSetNegotiationOptions(
          pc,
          rtpHeaderEncryptionPolicy,
          alwaysNegotiateDataChannels,
        ),
      );
    },
    op_webrtc_pc_set_remote_description(pc: number, kind: string, sdp: string) {
      return twoPhase(pc, getEngine().pcSetRemoteDescription(pc, kind, sdp));
    },
    op_webrtc_pc_transceivers(pc: number) {
      return json(getEngine().pcTransceivers(pc));
    },

    // --- Media (B3) -------------------------------------------------------
    op_webrtc_pc_add_transceiver(pc: number, arg: unknown) {
      return num(getEngine().pcAddTransceiver(pc, toJson(arg)));
    },
    op_webrtc_pc_attach_track(
      pc: number,
      key: number,
      track: unknown,
      streams: unknown,
    ) {
      num(getEngine().pcAttachTrack(pc, key, toJson(track), toJson(streams)));
    },
    op_webrtc_transceiver_set_direction(
      pc: number,
      key: number,
      direction: string,
    ) {
      num(getEngine().transceiverSetDirection(pc, key, direction));
    },
    op_webrtc_transceiver_stop(pc: number, key: number) {
      num(getEngine().transceiverStop(pc, key));
    },
    op_webrtc_transceiver_set_codec_preferences(
      pc: number,
      key: number,
      codecs: unknown,
    ) {
      num(getEngine().transceiverSetCodecPreferences(pc, key, toJson(codecs)));
    },
    // wpt100:hdrext
    op_webrtc_transceiver_set_header_extensions(
      pc: number,
      key: number,
      uris: unknown,
    ) {
      num(getEngine().transceiverSetHeaderExtensions(pc, key, toJson(uris)));
    },
    op_webrtc_sender_set_track_codec(pc: number, key: number, codec: unknown) {
      num(getEngine().senderSetTrackCodec(pc, key, toJson(codec)));
    },
    op_webrtc_sender_set_paused(pc: number, key: number, paused: boolean) {
      num(getEngine().senderSetPaused(pc, key, paused));
    },
    op_webrtc_sender_set_streams(pc: number, key: number, streams: unknown) {
      num(getEngine().senderSetStreams(pc, key, toJson(streams)));
    },
    op_webrtc_sender_parameters(pc: number, key: number) {
      return json(getEngine().senderParameters(pc, key));
    },
    op_webrtc_receiver_parameters(pc: number, key: number) {
      return json(getEngine().receiverParameters(pc, key));
    },
    op_webrtc_receiver_sources(pc: number, key: number, contributing: boolean) {
      return json(getEngine().receiverSources(pc, key, contributing));
    },
    op_webrtc_sender_write_rtp(pc: number, key: number, data: ArrayBufferView) {
      return num(getEngine().senderWriteRtp(pc, key, u8(data))) === 1;
    },
    op_webrtc_sender_write_frame(
      pc: number,
      key: number,
      data: ArrayBufferView,
      durationMs: number,
    ) {
      return num(
        getEngine().senderWriteFrame(pc, key, u8(data), durationMs),
      ) ===
        1;
    },
    op_webrtc_sender_write_frame_at(
      pc: number,
      key: number,
      data: ArrayBufferView,
      durationMs: number,
      rtpTimestamp: number,
    ) {
      return num(
        getEngine().senderWriteFrameAt(
          pc,
          key,
          u8(data),
          durationMs,
          rtpTimestamp >>> 0,
        ),
      ) === 1;
    },
    op_webrtc_sender_write_fake(pc: number, key: number, stereo: boolean) {
      return num(getEngine().senderWriteFake(pc, key, stereo)) === 1;
    },
    op_webrtc_sender_fake_frame(pc: number, key: number, stereo: boolean) {
      const e = getEngine();
      const bytes = e.senderFakeFrame(pc, key, stereo);
      if (bytes === null) {
        const code = e.lastErrorCode();
        throw errorFrom(code < 0 ? code : OPERATION_ERROR);
      }
      return decodeJsonAndBytes(bytes);
    },
    op_webrtc_receiver_transform(pc: number, key: number, on: boolean) {
      num(getEngine().receiverTransform(pc, key, on));
    },
    op_webrtc_receiver_read_rtp(pc: number, key: number, on: boolean) {
      num(getEngine().receiverReadRtp(pc, key, on));
    },
    // wpt100:mediasink
    op_webrtc_receiver_read_frames(pc: number, key: number, on: boolean) {
      num(getEngine().receiverReadFrames(pc, key, on));
    },
    op_webrtc_receiver_muted(pc: number, key: number, generation: number) {
      num(getEngine().receiverMuted(pc, key, generation >>> 0));
    },
    op_webrtc_sender_send_dtmf(
      pc: number,
      key: number,
      event: number,
      durationMs: number,
    ) {
      return num(getEngine().senderSendDtmf(pc, key, event, durationMs)) === 1;
    },
    op_webrtc_receiver_request_key_frame(pc: number, key: number) {
      return num(getEngine().receiverRequestKeyFrame(pc, key)) === 1;
    },
    op_webrtc_set_log_level(level: string) {
      num(getEngine().setLogLevel(level));
    },
  };

  const transport = Object.freeze({ __proto__: null, ...opsA, ...opsB });

  /** Creates a network: `Engine.networkCreate` resolves to
   * `{"network":handle}` or `{"error":code,"message"}` once its sockets are
   * bound (the gate's requests are answered meanwhile, by the waker). The
   * one place that knows the engine's form; `op_webrtc_network_create`
   * becomes this once the factory awaits it. */
  async function createNetwork(options: unknown): Promise<number> {
    const text = await getEngine().networkCreate(toJson(options));
    const value = JSON.parse(text);
    if (typeof value?.error === "number") {
      throw mapError(value.error, String(value.message ?? ""), classes);
    }
    if (typeof value?.network !== "number") {
      throw mapError(
        OPERATION_ERROR,
        `unexpected networkCreate result ${text}`,
        classes,
      );
    }
    return value.network;
  }

  /** Front end A's constructor and `setConfiguration()` throw NotCapable
   * for an ICE server the permissions refuse; rtci-ffi asks the gate only
   * when a connection first uses the server (an `icecandidateerror`). Each
   * server is asked here first, as the built-in check does (prompting the
   * same way). URLs that don't parse are left to the engine's SyntaxError. */
  function checkIceServers(config: unknown) {
    const servers = (config as { iceServers?: unknown })?.iceServers;
    if (!Array.isArray(servers)) return;
    const targets: IceServerTarget[] = [];
    for (const server of servers) {
      const urls = (server as { urls?: unknown })?.urls;
      for (const url of Array.isArray(urls) ? urls : [urls]) {
        const target = parseIceServerUrl(String(url));
        if (target === null) return;
        targets.push(target);
      }
    }
    for (const t of targets) {
      const answer = options.gate.decide({
        type: "gaterequest",
        ticket: 0,
        kind: "iceServer",
        dir: "connect",
        proto: t.proto,
        host: t.host,
        port: t.port,
        resolvedFrom: null,
      });
      if (!answer.allow) {
        throw mapError(
          NOT_CAPABLE,
          `Requires net access to "${
            netHost(t.host, t.port)
          }" for the ICE server ${t.url} (the permission is ${answer.state})`,
          classes,
        );
      }
    }
  }

  /** Closes the engine (every connection and network) and ends its
   * threads. The waker callback stays allocated (unref'd). */
  function dispose() {
    if (disposed) return;
    disposed = true;
    if (pollTimer !== null) clearTimeout(pollTimer);
    for (const [handle, state] of handles) {
      state.ended = true;
      endOperations(state);
      settleWaiter(state, handle);
    }
    handles.clear();
    refCount = 0;
    if (waker !== null && wakerRefed) {
      waker.unref();
      wakerRefed = false;
    }
    const e = engine;
    engine = null;
    if (e !== null) {
      try {
        e.clearWaker();
        e[Symbol.dispose]();
      } catch (error) {
        report(error);
      }
    }
  }

  return {
    transport,
    /** `createNetwork` for a factory that awaits it (see the op). */
    createNetwork,
    refOpPromise,
    unrefOpPromise,
    deferred,
    dispose,
    /** For tests: deliver what is queued, as a wake does. */
    onWake,
    /** For tests: how many promises keep the process alive. */
    get refCount() {
      return refCount;
    },
    get engineStarted() {
      return engine !== null;
    },
    /** How the engine wakes JavaScript. */
    get wake(): "thread-safe" | "poll" {
      return pollMode ? "poll" : "thread-safe";
    },
  };
}

export type FfiTransport = ReturnType<typeof createFfiTransport>;
