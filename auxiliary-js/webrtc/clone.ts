// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// What the runtime does for front end A's WebRTC objects in postMessage,
// done by the shim (a library can't register a transferable or a
// serializable type with the runtime):
//
// - Transferring an `RTCDataChannel` (W3C WebRTC 6.2). The vendored
//   05_transfer.js keeps the channel where its connection is and entangles a
//   MessageChannel between the original (detached: readyState "closed") and
//   the received channel, which sends and receives over the port. The shim
//   runs its transfer steps when a channel is in a postMessage transfer list,
//   puts a token holding the port and the data holder in the channel's place
//   (the port goes in the transfer list), and runs the receiving steps where
//   the token arrives.
// - Serializing what front end A brands with `hostObjectBrand`:
//   `RTCEncodedVideoFrame` / `RTCEncodedAudioFrame` (an encoded transform's
//   frames cross to its worker this way) and `RTCCertificate`. The shim calls
//   the brand's serializer and puts the result in a token; the receiving side
//   deserializes it.
//
// The wrappers: `postMessage` on `Worker.prototype`, `MessagePort.prototype`
// and a worker's global scope encode; a `data` accessor on
// `MessageEvent.prototype` decodes, once per event, on first read (Deno's
// MessageEvent assigns `this.data` in its constructor, which the accessor's
// setter takes). A message with no WebRTC object passes through untouched;
// one with tokens travels in an envelope (`{ [ENVELOPE]: 1, value }`), so a
// receiver checks one key.

/** The envelope's key (strings: symbols don't survive a structured clone). */
export const ENVELOPE = "__rtciWebrtcMessage";
/** A token's key. */
export const TOKEN = "__rtciWebrtcToken";

// deno-lint-ignore no-explicit-any
type Any = any;

export interface CloneHooks {
  /** The env's `core.hostObjectBrand`. */
  brand: symbol;
  /** 05_transfer.js' transfer steps: detaches the channel and returns the
   * port to transfer and the data holder it posted. */
  sendChannel(channel: object): { port: MessagePort; holder: unknown };
  /** 05_transfer.js' transfer-receiving steps, given what `sendChannel`
   * returned. */
  receiveChannel(port: MessagePort, holder: unknown): unknown;
  /** A serialized frame or certificate back to its object; the serialized
   * value as it is when it can't be (a certificate in a worker). */
  deserialize(serialized: { type: string }): unknown;
}

function dataCloneError(message: string): Error {
  return new DOMException(message, "DataCloneError");
}

function isPlainObject(value: object): boolean {
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Replaces the WebRTC objects in `message` with tokens, and the channels in
 * `transfer` with their ports. `changed` is false (and nothing is copied)
 * when there were none.
 */
export function encodeMessage(
  hooks: CloneHooks,
  message: unknown,
  transfer: readonly unknown[],
): { message: unknown; transfer: unknown[]; changed: boolean } {
  const isChannel = (v: unknown): boolean =>
    v !== null && typeof v === "object" &&
    (v as Any)[hooks.brand] === "RTCDataChannel";
  const sent = new Map<object, { port: MessagePort; holder: unknown }>();
  const outTransfer: unknown[] = [];
  for (const item of transfer) {
    if (isChannel(item)) {
      const channel = item as object;
      if (sent.has(channel)) {
        throw dataCloneError("An RTCDataChannel is in the transfer list twice");
      }
      const steps = hooks.sendChannel(channel);
      sent.set(channel, steps);
      outTransfer.push(steps.port);
    } else {
      outTransfer.push(item);
    }
  }
  let changed = sent.size > 0;
  const seen = new Map<object, unknown>();
  const walk = (value: unknown): unknown => {
    if (value === null || typeof value !== "object") return value;
    if (seen.has(value)) return seen.get(value);
    if (isChannel(value)) {
      const steps = sent.get(value);
      if (steps === undefined) {
        throw dataCloneError(
          "An RTCDataChannel can only be posted in the transfer list",
        );
      }
      changed = true;
      const token = { [TOKEN]: "RTCDataChannel", ...steps };
      seen.set(value, token);
      return token;
    }
    const serialize = (value as Any)[hooks.brand];
    if (typeof serialize === "function") {
      changed = true;
      const token = { [TOKEN]: "serialized", value: serialize.call(value) };
      seen.set(value, token);
      return token;
    }
    if (Array.isArray(value)) {
      const out: unknown[] = [];
      seen.set(value, out);
      let differs = false;
      for (let i = 0; i < value.length; ++i) {
        const v = walk(value[i]);
        if (v !== value[i]) differs = true;
        out.push(v);
      }
      if (!differs) seen.set(value, value);
      return differs ? out : value;
    }
    if (value instanceof Map) {
      const out = new Map();
      seen.set(value, out);
      let differs = false;
      for (const [k, v] of value) {
        const k2 = walk(k);
        const v2 = walk(v);
        if (k2 !== k || v2 !== v) differs = true;
        out.set(k2, v2);
      }
      if (!differs) seen.set(value, value);
      return differs ? out : value;
    }
    if (value instanceof Set) {
      const out = new Set();
      seen.set(value, out);
      let differs = false;
      for (const v of value) {
        const v2 = walk(v);
        if (v2 !== v) differs = true;
        out.add(v2);
      }
      if (!differs) seen.set(value, value);
      return differs ? out : value;
    }
    if (isPlainObject(value)) {
      const out: Record<string, unknown> = {};
      seen.set(value, out);
      let differs = false;
      for (const key of Object.keys(value)) {
        const v = (value as Record<string, unknown>)[key];
        const v2 = walk(v);
        if (v2 !== v) differs = true;
        out[key] = v2;
      }
      if (!differs) seen.set(value, value);
      return differs ? out : value;
    }
    // Anything else (buffers, ports, dates, class instances) is the
    // structured clone's.
    return value;
  };
  const encoded = walk(message);
  if (!changed) return { message, transfer: [...transfer], changed: false };
  return {
    message: { [ENVELOPE]: 1, value: encoded },
    transfer: outTransfer,
    changed: true,
  };
}

/** Turns an envelope's tokens back into objects; anything else as it is. */
export function decodeMessage(hooks: CloneHooks, data: unknown): unknown {
  if (
    data === null || typeof data !== "object" || !Object.hasOwn(data, ENVELOPE)
  ) {
    return data;
  }
  const seen = new Map<object, unknown>();
  const walk = (value: unknown): unknown => {
    if (value === null || typeof value !== "object") return value;
    if (seen.has(value)) return seen.get(value);
    if (Object.hasOwn(value, TOKEN)) {
      const token = value as Any;
      let out: unknown;
      if (token[TOKEN] === "RTCDataChannel") {
        out = hooks.receiveChannel(token.port, token.holder);
      } else if (token[TOKEN] === "serialized") {
        out = hooks.deserialize(token.value);
      } else {
        out = value;
      }
      seen.set(value, out);
      return out;
    }
    if (Array.isArray(value)) {
      seen.set(value, value);
      for (let i = 0; i < value.length; ++i) value[i] = walk(value[i]);
      return value;
    }
    if (value instanceof Map) {
      seen.set(value, value);
      const entries = [...value];
      value.clear();
      for (const [k, v] of entries) value.set(walk(k), walk(v));
      return value;
    }
    if (value instanceof Set) {
      seen.set(value, value);
      const items = [...value];
      value.clear();
      for (const v of items) value.add(walk(v));
      return value;
    }
    if (isPlainObject(value)) {
      seen.set(value, value);
      const record = value as Record<string, unknown>;
      for (const key of Object.keys(record)) record[key] = walk(record[key]);
      return value;
    }
    return value;
  };
  // The received copy is ours to change in place.
  return walk((data as Any).value);
}

/** `postMessage`'s second argument as a transfer list and the rest. */
function splitTransfer(
  transferOrOptions: unknown,
): { transfer: unknown[]; options: Record<string, unknown> | null } {
  if (Array.isArray(transferOrOptions)) {
    return { transfer: transferOrOptions, options: null };
  }
  if (transferOrOptions !== null && typeof transferOrOptions === "object") {
    const options = transferOrOptions as Record<string, unknown>;
    const transfer = options.transfer;
    return {
      transfer: transfer === undefined || transfer === null
        ? []
        : Array.from(transfer as Iterable<unknown>),
      options,
    };
  }
  return { transfer: [], options: null };
}

/** `postMessage` that encodes first. */
function encodingPostMessage(
  hooks: () => CloneHooks | null,
  original: (...args: unknown[]) => unknown,
) {
  return function postMessage(this: unknown, ...args: unknown[]) {
    const h = hooks();
    if (h === null || args.length === 0) return original.apply(this, args);
    const { transfer, options } = splitTransfer(args[1]);
    const encoded = encodeMessage(h, args[0], transfer);
    if (!encoded.changed) return original.apply(this, args);
    return original.call(
      this,
      encoded.message,
      options === null ? encoded.transfer : {
        ...options,
        transfer: encoded.transfer,
      },
    );
  };
}

/** The realm's shim whose hooks the wrappers use (one per global object; a
 * second install replaces the first's). */
const CURRENT = Symbol.for("rtci.webrtc.cloneHooks");

/**
 * Installs the wrappers on this realm's `Worker.prototype.postMessage`,
 * `MessagePort.prototype.postMessage`, a worker's `postMessage`, and
 * `MessageEvent.prototype.data`. Returns the function that removes them.
 */
export function installCloneHooks(hooks: CloneHooks): () => void {
  const g = globalThis as Any;
  g[CURRENT] = hooks;
  const current = () => (g[CURRENT] as CloneHooks | undefined) ?? null;
  const undo: (() => void)[] = [];
  const wrapMethod = (target: Any, name: string) => {
    if (target === undefined || target === null) return;
    const before = Object.getOwnPropertyDescriptor(target, name);
    const original = before?.value ?? target[name];
    if (typeof original !== "function") return;
    if ((original as Any)[CURRENT] === true) return; // wrapped already
    const wrapped = encodingPostMessage(current, original);
    Object.defineProperty(wrapped, CURRENT, { value: true });
    try {
      Object.defineProperty(target, name, {
        value: wrapped,
        writable: true,
        enumerable: before?.enumerable ?? false,
        configurable: true,
      });
    } catch {
      return;
    }
    undo.push(() => {
      if (before === undefined) delete target[name];
      else Object.defineProperty(target, name, before);
    });
  };
  wrapMethod(g.Worker?.prototype, "postMessage");
  wrapMethod(g.MessagePort?.prototype, "postMessage");
  const workerScope = typeof g.WorkerGlobalScope === "function" &&
    g instanceof g.WorkerGlobalScope;
  if (workerScope) wrapMethod(g, "postMessage");

  // MessageEvent's `data`: an accessor its constructor's assignment goes
  // through; decoded on first read.
  const proto = g.MessageEvent?.prototype;
  const before = proto && Object.getOwnPropertyDescriptor(proto, "data");
  if (proto && !(before?.get as Any)?.[CURRENT]) {
    const raw = new WeakMap<object, unknown>();
    const decoded = new WeakMap<object, unknown>();
    const get = function (this: object) {
      if (decoded.has(this)) return decoded.get(this);
      const value = before?.get ? before.get.call(this) : raw.get(this);
      const h = current();
      const out = h === null ? value : decodeMessage(h, value);
      decoded.set(this, out);
      return out;
    };
    const set = function (this: object, value: unknown) {
      decoded.delete(this);
      if (before?.set) before.set.call(this, value);
      else raw.set(this, value);
    };
    Object.defineProperty(get, CURRENT, { value: true });
    Object.defineProperty(proto, "data", {
      get,
      set,
      enumerable: true,
      configurable: true,
    });
    undo.push(() => {
      if (before === undefined) delete proto.data;
      else Object.defineProperty(proto, "data", before);
    });
  }
  return () => {
    for (const fn of undo.reverse()) fn();
    if (g[CURRENT] === hooks) delete g[CURRENT];
  };
}

/**
 * A forwarded event's payload is a view of the drained batch (events.ts),
 * and a structured clone copies a view's whole buffer: a plain object's
 * views onto a larger buffer are sliced first, so a transferred channel's
 * message carries its own bytes only.
 */
export function compactViews(message: unknown): unknown {
  if (
    message === null || typeof message !== "object" ||
    !isPlainObject(message)
  ) {
    return message;
  }
  let out: Record<string, unknown> | null = null;
  for (const key of Object.keys(message)) {
    const v = (message as Record<string, unknown>)[key];
    if (
      ArrayBuffer.isView(v) && !(v instanceof DataView) &&
      v.byteLength < v.buffer.byteLength
    ) {
      out ??= { ...(message as Record<string, unknown>) };
      out[key] = (v as Uint8Array).slice();
    }
  }
  return out ?? message;
}

/**
 * What 05_transfer.js asks of the runtime (env members), over public APIs:
 * the port to transfer is the transferable "resource" itself, and the data
 * holder it posts first on its MessageChannel is recorded so the receiving
 * side can read it synchronously (from the token) instead of from the port.
 */
export function createTransferBridge(
  NativeMessageChannel: typeof MessageChannel,
) {
  /** port2 -> the first message posted on its port1 (the data holder). */
  const firstMessages = new WeakMap<MessagePort, unknown>();
  /** A received port -> its holder, for `op_message_port_recv_message_sync`. */
  const received = new WeakMap<MessagePort, unknown>();

  /** env.MessageChannel: a real one whose port1 records its first message. */
  const RecordingMessageChannel = function MessageChannel() {
    const channel = new NativeMessageChannel();
    const { port1, port2 } = channel;
    let first = true;
    Object.defineProperty(port1, "postMessage", {
      value: function postMessage(this: MessagePort, ...args: unknown[]) {
        if (first) {
          first = false;
          firstMessages.set(port2, args[0]);
        }
        args[0] = compactViews(args[0]);
        // The prototype's (the wrapped one, after install), looked up now.
        return (Object.getPrototypeOf(this).postMessage as Any).apply(
          this,
          args,
        );
      },
      writable: true,
      configurable: true,
    });
    return channel;
  } as unknown as typeof MessageChannel;

  return {
    MessageChannel: RecordingMessageChannel,
    getTransferableResource(name: string) {
      if (name !== "MessagePort") {
        throw dataCloneError(`No transferable resource ${name}`);
      }
      return {
        send: (port: MessagePort) => port,
        receive: (port: MessagePort) => port,
      };
    },
    /** The holder a port came with (taken once). */
    recvMessageSync(port: MessagePort): unknown {
      if (!received.has(port)) return null;
      const holder = received.get(port);
      received.delete(port);
      return holder;
    },
    deserializeJsMessageData: (raw: unknown) => [raw, []],
    getMessagePortId: (port: MessagePort | null | undefined) => port ?? null,
    /** After the transfer steps: the holder their port1 posted. */
    holderOf: (port: MessagePort) => firstMessages.get(port),
    /** Before the receiving steps: the holder the token carried. */
    expect(port: MessagePort, holder: unknown) {
      received.set(port, holder);
    },
  };
}

export type TransferBridge = ReturnType<typeof createTransferBridge>;
