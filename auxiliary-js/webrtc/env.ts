// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// Front end B's `env`: what the shared W3C factories need besides the
// WebRTC ops (the list is the header comment of vendor/01_webrtc.js), built
// from public globals only, plus the vendored primordials and webidl. The
// known differences from front end A are listed in DELTAS (and the README).

import * as types from "node:util/types";
import makePrimordials from "./vendor/00_primordials.js";
import makeWebidl from "./vendor/00_webidl.js";
import type { TransferBridge } from "./clone.ts";
import type { FfiTransport } from "./transport_ffi.ts";

/** Where front end B's env differs from front end A's (README "Known
 * differences"). */
export const DELTAS: readonly string[] = Object.freeze([
  "isTrusted: events the shim fires have isTrusted === false (setIsTrusted is a no-op: only the runtime can set it).",
  "markNotSerializable is a no-op: structuredClone() of an RTCSessionDescription, RTCIceCandidate, RTCError, RTCStatsReport, RTCIceCandidatePair or RTCRtp* object copies its own enumerable properties instead of throwing a DataCloneError.",
  "hostObjectBrand is a private symbol the runtime doesn't know: install() wraps postMessage on Worker, MessagePort and a worker's global scope, so a transferred RTCDataChannel and a serialized RTCCertificate or RTCEncoded*Frame travel as tokens (turned back by a data accessor install() adds to MessageEvent.prototype); structuredClone() and load() without install() don't do this (a channel isn't transferable there, a frame or certificate clones to a plain object).",
  "A worker that imports the shim takes an RTCRtpScriptTransform's message in a message listener install() adds: message listeners added before the shim loaded see it (as a message event) first.",
  "The isolated IdP worker (WebRTC Identity) needs Worker's deno.permissions option (--unstable-worker-options on Deno); without it an IdP fails with idp-load-failure, never with a worker that has the app's permissions. The IdP proxy runs from a blob: URL, not the IdP's URL.",
  "fetch, Worker, crypto, URL, timers, streams, events and MessageChannel are the globals as they were when the shim was installed (front end A uses the runtime's internal ones, which an app can't replace).",
  "primordials are captured when the shim is installed: built-ins an app changed before that are seen changed.",
  "Timers the factories use (createSystemTimer, op_void_async_deferred) are ordinary timers: deno test's op sanitizer sees them, and an unref'd one is Deno.unrefTimer'd.",
  "core.decode is TextDecoder with ignoreBOM (a leading U+FEFF in a text message is kept).",
  "webidl's isProxy and the ArrayBuffer checks come from node:util/types.",
  "Received payloads are copied once (into the drained batch) and each event is JSON; front end A hands the engine's buffers over without a copy.",
]);

/** The parts of the transport the env forwards (ref / unref, deferred). */
type TransportHooks = Pick<
  FfiTransport,
  "refOpPromise" | "unrefOpPromise" | "deferred"
>;

export interface EnvOptions {
  hooks: TransportHooks;
  /** The sibling factories' instances, made once on first use. */
  module: (name: string) => unknown;
  /** What 05_transfer.js asks of the runtime (clone.ts). */
  bridge: TransferBridge;
}

// deno-lint-ignore no-explicit-any
type Any = any;

/** A fresh capture of the built-ins (the vendored 00_primordials.js run over
 * a shadow of the global object, so the real one is never written). */
export function capturePrimordials(): Any {
  const shadow = Object.create(globalThis, {
    __bootstrap: { value: undefined, writable: true, configurable: true },
  });
  makePrimordials(shadow);
  return shadow.__bootstrap.primordials;
}

/** The vendored webidl over `primordials` and a private `internals`. */
export function createWebidl(primordials: Any, internals: object): Any {
  return makeWebidl({
    primordials,
    internals,
    core: {
      isArrayBuffer: types.isArrayBuffer,
      isDataView: types.isDataView,
      isSharedArrayBuffer: types.isSharedArrayBuffer,
      isTypedArray: types.isTypedArray,
      isProxy: types.isProxy,
    },
  });
}

/** WHATWG `defineEventHandler` (an `on<name>` attribute over a listener),
 * as ext/web/02_event.js. */
export function defineEventHandler(
  emitter: object,
  name: string,
  init?: (target: EventTarget) => void,
  isSpecialErrorEventHandler = false,
) {
  const handlers = Symbol.for("rtci-ffi.eventHandlers");
  type Wrapped = ((this: unknown, event: Event) => unknown) & {
    handler: unknown;
  };
  type Target = EventTarget & { [handlers]?: Map<string, Wrapped> };
  Object.defineProperty(emitter, `on${name}`, {
    get(this: Target) {
      return this[handlers]?.get(name)?.handler ?? null;
    },
    set(this: Target, value: unknown) {
      if (typeof value !== "object" && typeof value !== "function") {
        value = null;
      }
      if (!this[handlers]) {
        Object.defineProperty(this, handlers, { value: new Map() });
      }
      const map = this[handlers]!;
      let wrapper = map.get(name);
      if (value === null) {
        if (wrapper) {
          map.delete(name);
          this.removeEventListener(name, wrapper);
        }
      } else if (wrapper) {
        wrapper.handler = value;
      } else {
        wrapper = function (this: unknown, event: Event) {
          const handler = wrapper!.handler;
          if (typeof handler !== "function") return;
          if (
            isSpecialErrorEventHandler && event instanceof ErrorEvent &&
            event.type === "error"
          ) {
            const ret = handler.call(
              this,
              event.message,
              event.filename,
              event.lineno,
              event.colno,
              event.error,
            );
            if (ret === true) event.preventDefault();
            return;
          }
          return handler.call(this, event);
        } as Wrapped;
        wrapper.handler = value;
        map.set(name, wrapper);
        this.addEventListener(name, wrapper);
        init?.(this);
      }
    },
    configurable: true,
    enumerable: true,
  });
}

/** `op_base64_encode_from_buffer(bytes, start, end)`. */
function base64(bytes: Uint8Array, start: number, end: number): string {
  let binary = "";
  const CHUNK = 0x8000;
  for (let i = start; i < end; i += CHUNK) {
    binary += String.fromCharCode(
      ...bytes.subarray(i, Math.min(i + CHUNK, end)),
    );
  }
  return btoa(binary);
}

/** `loadWorkers()` for 06_identity.js's IdP proxy: a Worker that takes the
 * runtime's `internalWorkerOptions` (`sourceCode`, `noPermissions`) and
 * runs the source from a blob: URL with no permissions, or fails. */
function idpWorkers(Worker: typeof globalThis.Worker) {
  const internalWorkerOptions = Symbol("internalWorkerOptions");
  // Called with `new`; returns the real Worker.
  function IdpWorker(
    _url: string | URL,
    options: Record<PropertyKey, Any> = {},
  ) {
    {
      const internal = options[internalWorkerOptions] ?? {};
      if (typeof internal.sourceCode !== "string" || !internal.noPermissions) {
        throw new TypeError("rtci-ffi: only the IdP proxy worker is supported");
      }
      const url = URL.createObjectURL(
        new Blob([internal.sourceCode], { type: "text/javascript" }),
      );
      try {
        // `deno.permissions: "none"` (unstable worker options): the IdP
        // runs with no permissions. Where the option isn't accepted this
        // throws, and the IdP fails to load: never a worker with the app's
        // permissions.
        return new Worker(url, {
          type: "module",
          name: options.name,
          deno: { permissions: "none" },
        } as WorkerOptions);
      } finally {
        // The worker has fetched (or failed to fetch) the blob by the time
        // it runs; revoking after a tick keeps the URL from leaking.
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
    }
  }
  return { Worker: IdpWorker, internalWorkerOptions };
}

/** The env for `createWebRtc(transport, env)` and its siblings. */
export function createEnv(options: EnvOptions): Any {
  const g = globalThis as Any;
  const primordials = capturePrimordials();
  const internals = {};
  const webidl = createWebidl(primordials, internals);
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { ignoreBOM: true });
  const { hooks, bridge } = options;
  // Captured now: the shim keeps working if the app replaces a global later.
  const {
    DOMException,
    Event,
    EventTarget,
    MessageEvent,
    Blob,
    performance,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    ReadableStream,
    WritableStream,
    TransformStream,
    crypto,
    CryptoKey,
    URL,
    atob,
    fetch,
    Worker,
    reportError,
  } = g;
  const WorkerGlobalScope = g.WorkerGlobalScope ??
    // The main thread: a class no global object is an instance of.
    function WorkerGlobalScope() {};

  return Object.freeze({
    __proto__: null,
    primordials,
    internals,
    core: Object.freeze({
      __proto__: null,
      encode: (text: string) => encoder.encode(text),
      decode: (bytes: Uint8Array) => decoder.decode(bytes),
      isAnyArrayBuffer: types.isAnyArrayBuffer,
      isDataView: types.isDataView,
      hostObjectBrand: Symbol("hostObjectBrand (no effect in front end B)"),
      createSystemTimer(fn: () => void, ms: number, refed: boolean) {
        const id = setTimeout(fn, ms);
        if (!refed) Deno.unrefTimer(id);
        return id;
      },
      refOpPromise: hooks.refOpPromise,
      unrefOpPromise: hooks.unrefOpPromise,
      getTransferableResource: bridge.getTransferableResource,
    }),
    ops: Object.freeze({
      __proto__: null,
      op_base64_encode_from_buffer: base64,
      op_message_port_recv_message_sync: bridge.recvMessageSync,
      op_void_async_deferred: hooks.deferred,
    }),
    webidl,
    DOMException,
    defineEventHandler,
    Event,
    EventTarget,
    MessageEvent,
    reportException: (error: unknown) => reportError(error),
    setIsTrusted: () => {},
    Blob,
    BlobPrototype: Blob.prototype,
    performance,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    unrefTimer: (id: number) => Deno.unrefTimer(id),
    ReadableStream,
    WritableStream,
    TransformStream,
    // Records the data holder 05_transfer.js posts first (clone.ts).
    MessageChannel: bridge.MessageChannel,
    markNotSerializable: () => {},
    deserializeJsMessageData: bridge.deserializeJsMessageData,
    getMessagePortId: bridge.getMessagePortId,
    WorkerGlobalScope,
    crypto,
    CryptoKey,
    URL,
    atob,
    getLocationHref: () => {
      try {
        return g.location?.href;
      } catch {
        // Deno without --location: no location, as front end A reports.
        return undefined;
      }
    },
    loadFetch: () => ({ fetch }),
    loadWorkers: () => idpWorkers(Worker),
    module: options.module,
  });
}
