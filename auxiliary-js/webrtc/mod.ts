// Copyright 2026 Brainwires. MIT OR Apache-2.0.

/**
 * The W3C WebRTC API for Dodo (and any Deno runtime without built-in
 * WebRTC), over the rtci-ffi library through plain FFI: no runtime changes.
 * The same shim runs on the Denext-Deno fork, which has WebRTC built in;
 * there `install({ replace: true })` puts this one in its place.
 *
 * ```ts
 * import { install } from "./auxiliary-js/webrtc/mod.ts";
 * await install({ dir: "/abs/path/rtci-ffi" });
 * const pc = new RTCPeerConnection();
 * ```
 *
 * Or in one line, in the main module or a worker:
 * `import "./auxiliary-js/webrtc/auto.ts";` (the directory from
 * `RTCI_FFI_DIR`). Workers that load it share the process-wide engine,
 * receive transferred `RTCDataChannel`s and run `RTCRtpScriptTransform`s.
 *
 * The directory holds rtci-ffi v0.1.1's `rtci_ffi.<target>.<ext>`,
 * `rtci_ffi.ts` and `rust_type.ts`, each checked against the SHA-256 pinned
 * in release.ts before it is opened (tools/fetch_library.ts downloads them).
 * Run with `--unstable-ffi --allow-ffi=/abs/path/rtci-ffi/rtci_ffi.<target>.<ext>`
 * (scoped to the one library), `--allow-read` of the directory, and the
 * `--allow-net` the connections need. Every value crosses in buffers the
 * shim owns, so nothing needs a bare `--allow-ffi`; the engine then wakes
 * JavaScript by polling (`wake: "auto"`), as only a bare grant allows the
 * thread-safe callback. `--allow-ffi` gives the library full native rights:
 * its permission gate is cooperative, not a sandbox (README.md).
 *
 * @module
 */

import webrtcScript from "./vendor/01_webrtc.js";
import mediaDevicesScript from "./vendor/02_media_devices.js";
import encodedTransformScript from "./vendor/03_encoded_transform.js";
import sframeScript from "./vendor/04_sframe.js";
import transferScript from "./vendor/05_transfer.js";
import identityScript from "./vendor/06_identity.js";
import { createEnv, DELTAS } from "./env.ts";
import { createGate, type PermissionsLike } from "./gate.ts";
import { type LibraryOptions, loadLibrary } from "./library.ts";
import { adaptEngine } from "./engine_abi.ts";
import {
  type CloneHooks,
  createTransferBridge,
  installCloneHooks,
} from "./clone.ts";
import {
  createFfiTransport,
  type EngineLike,
  type FfiTransport,
} from "./transport_ffi.ts";
import { defaultErrorClasses, notSupported } from "./errors.ts";
import { defineEventHandler } from "./env.ts";

export { DELTAS } from "./env.ts";
export { installCloneHooks } from "./clone.ts";
export {
  EXPECTED_BUILD_ID,
  LIBRARY_DIR_ENV,
  LibraryError,
  type LibraryOptions,
} from "./library.ts";
export { PINNED_SHA256, RTCI_FFI_VERSION } from "./release.ts";
export { UNSUPPORTED } from "./transport_ffi.ts";

export interface LoadOptions extends LibraryOptions {
  /** Ask the user about a `prompt` permission state (default `true`; with
   * `false` only granted permissions allow, as `--no-prompt`). */
  prompt?: boolean;
  /** How the engine wakes JavaScript. `"auto"` (default): the thread-safe
   * callback under a bare `--allow-ffi` (or `--allow-all`), else polling: a
   * path-scoped grant doesn't allow `Deno.UnsafeCallback`, and asking for it
   * would prompt. */
  wake?: "auto" | "thread-safe" | "poll";
  /** The engine's log level at start (`Deno.webrtc.setLogLevel`'s names). */
  logLevel?: string;
  /** Tests: the permissions the gate answers from. */
  permissions?: PermissionsLike;
  /** `"shared"` (default): the process-wide engine (`Engine.shared`): the
   * main thread and every worker that loads the shim run one engine thread,
   * each with its own events, gate and connections. `"own"`: an engine
   * thread of this realm's own (`new Engine`). */
  engine?: "shared" | "own";
}

export interface InstallOptions extends LoadOptions {
  /** Replace globals that already exist (the built-in WebRTC of the
   * Denext-Deno fork). Default `false`: they are left alone. */
  replace?: boolean;
}

/** The globals `install()` defines, as front end A does: the W3C classes and
 * the encoded frames and SFrame streams on every global object;
 * `RTCIdentityAssertion`, the media-device classes (and
 * `navigator.mediaDevices`), `RTCRtpScriptTransform` and the SFrame
 * transforms on the window's; `RTCRtpScriptTransformer`, `RTCTransformEvent`
 * and `KeyFrameRequestEvent` (and `onrtctransform`) on a worker's. */
export const GLOBAL_NAMES = Object.freeze(
  [
    "InputDeviceInfo",
    "KeyFrameRequestEvent",
    "MediaDeviceInfo",
    "MediaDevices",
    "OverconstrainedError",
    "MediaStream",
    "MediaStreamTrack",
    "MediaStreamTrackEvent",
    "RTCCertificate",
    "RTCDTMFSender",
    "RTCDTMFToneChangeEvent",
    "RTCDataChannel",
    "RTCDataChannelEvent",
    "RTCDtlsTransport",
    "RTCEncodedAudioFrame",
    "RTCEncodedVideoFrame",
    "RTCError",
    "RTCErrorEvent",
    "RTCIceCandidate",
    "RTCIceCandidatePair",
    "RTCIceTransport",
    "RTCIdentityAssertion",
    "RTCPeerConnection",
    "RTCPeerConnectionIceErrorEvent",
    "RTCPeerConnectionIceEvent",
    "RTCRtpReceiver",
    "RTCRtpSFrameDecryptor",
    "RTCRtpSFrameEncryptor",
    "RTCRtpScriptTransform",
    "RTCRtpScriptTransformer",
    "RTCRtpSender",
    "RTCRtpTransceiver",
    "RTCSctpTransport",
    "RTCSessionDescription",
    "RTCStatsReport",
    "RTCTrackEvent",
    "RTCTransformEvent",
    "SFrameDecryptorStream",
    "SFrameEncryptorStream",
    "SFrameTransformErrorEvent",
  ] as const,
);

type GlobalName = (typeof GLOBAL_NAMES)[number];

/** Where a global comes from (default: the "webrtc" factory) and which
 * global objects get it (default: every one). */
const GLOBAL_SOURCES: Readonly<
  Partial<Record<GlobalName, { module?: string; scope?: "window" | "worker" }>>
> = {
  InputDeviceInfo: { module: "mediaDevices", scope: "window" },
  MediaDeviceInfo: { module: "mediaDevices", scope: "window" },
  MediaDevices: { module: "mediaDevices", scope: "window" },
  OverconstrainedError: { module: "mediaDevices", scope: "window" },
  RTCIdentityAssertion: { scope: "window" },
  KeyFrameRequestEvent: { module: "encodedTransform", scope: "worker" },
  RTCEncodedAudioFrame: { module: "encodedTransform" },
  RTCEncodedVideoFrame: { module: "encodedTransform" },
  RTCRtpScriptTransform: { module: "encodedTransform", scope: "window" },
  RTCRtpScriptTransformer: { module: "encodedTransform", scope: "worker" },
  RTCTransformEvent: { module: "encodedTransform", scope: "worker" },
  RTCRtpSFrameDecryptor: { module: "sframe", scope: "window" },
  RTCRtpSFrameEncryptor: { module: "sframe", scope: "window" },
  SFrameDecryptorStream: { module: "sframe" },
  SFrameEncryptorStream: { module: "sframe" },
  SFrameTransformErrorEvent: { module: "sframe" },
};

/** What `install()` needs of `build()` beyond the public API. */
const INTERNAL = Symbol("rtci webrtc internals");

interface Internal {
  cloneHooks: CloneHooks;
  /** 03_encoded_transform.js' worker side: the message key, the receiver. */
  transformKey: string;
  receiveTransform(message: unknown, dispatch: (e: Event) => void): boolean;
}

/** Whether this global object is a worker's. */
export function isWorkerScope(g: object = globalThis): boolean {
  const scope = (g as { WorkerGlobalScope?: unknown }).WorkerGlobalScope;
  return typeof scope === "function" && g instanceof scope;
}

// deno-lint-ignore no-explicit-any
type Any = any;

export interface RtciWebRtc {
  /** The W3C classes by name (`RTCPeerConnection`, ...). */
  classes: Readonly<Record<GlobalName, Any>>;
  /** `navigator.mediaDevices` (the fake devices with
   * `DENO_FAKE_MEDIA_DEVICES=1`; none otherwise). */
  mediaDevices(): Any;
  /** `Deno.webrtc` (`createNetwork`, `setLogLevel`, certificates, ...). */
  webrtc: Any;
  /** The globals `install()` defined (empty for `load()`). */
  installed: readonly string[];
  /** Front end B's known differences from the built-in front end. */
  deltas: readonly string[];
  /** How the engine wakes JavaScript (`wake`, resolved). */
  wake: "thread-safe" | "poll";
  /** Closes every connection, ends the engine's threads, and removes the
   * globals `install()` defined. */
  dispose(): void;
}

/** `wake: "auto"` resolved: the thread-safe callback only when the `ffi`
 * permission is granted without a path (creating a `Deno.UnsafeCallback`
 * checks that; under `--allow-ffi=<library>` it would throw or prompt). */
export function resolveWake(
  wake: LoadOptions["wake"],
  permissions: Pick<PermissionsLike, "querySync"> = Deno
    .permissions as unknown as PermissionsLike,
): "thread-safe" | "poll" {
  if (wake === "thread-safe" || wake === "poll") return wake;
  try {
    return permissions.querySync({ name: "ffi" }).state === "granted"
      ? "thread-safe"
      : "poll";
  } catch {
    return "poll";
  }
}

/** Opens the library and builds the API without touching any global. */
export async function load(options: LoadOptions = {}): Promise<RtciWebRtc> {
  const lib = await loadLibrary(options);
  const engineOptions = JSON.stringify(
    options.logLevel ? { logLevel: options.logLevel } : {},
  );
  const transport = createFfiTransport({
    createEngine: (): EngineLike =>
      adaptEngine(
        options.engine === "own"
          ? new lib.Engine(engineOptions)
          : lib.Engine.shared(engineOptions),
      ),
    gate: createGate({
      prompt: options.prompt,
      permissions: options.permissions,
    }),
    wake: resolveWake(options.wake),
  });
  return build(transport, []);
}

/** `build` over any transport (tests use a fake engine). */
export function build(
  transport: FfiTransport,
  installed: string[],
): RtciWebRtc {
  const classes = defaultErrorClasses();
  const factories: Record<string, Any> = {
    webrtc: webrtcScript.createWebRtc,
    mediaDevices: mediaDevicesScript.createMediaDevices,
    encodedTransform: encodedTransformScript.createEncodedTransform,
    sframe: sframeScript.createSFrame,
    identity: identityScript.createIdentity,
    transfer: transferScript.createTransfer,
  };
  const instances: Record<string, unknown> = {};
  const module = (name: string): unknown => {
    if (Object.hasOwn(instances, name)) return instances[name];
    const factory = factories[name];
    if (factory === undefined) {
      throw notSupported(classes, `The WebRTC module "${name}"`, "-");
    }
    const instance = factory(transport.transport, env);
    instances[name] = instance;
    return instance;
  };
  const bridge = createTransferBridge(globalThis.MessageChannel);
  const env = createEnv({ hooks: transport, module, bridge });
  const webrtc = module("webrtc") as Any;
  const named: Record<string, Any> = {};
  for (const name of GLOBAL_NAMES) {
    const source = GLOBAL_SOURCES[name]?.module ?? "webrtc";
    named[name] = (module(source) as Any)[name];
  }
  const unload = () => transport.dispose();
  globalThis.addEventListener("unload", unload);
  const cloneHooks: CloneHooks = {
    brand: env.core.hostObjectBrand,
    sendChannel(channel) {
      const port = (module("transfer") as Any).transferSteps(
        channel,
      ) as MessagePort;
      return { port, holder: bridge.holderOf(port) };
    },
    receiveChannel(port, holder) {
      bridge.expect(port, holder);
      return (module("transfer") as Any).transferReceivingSteps(port);
    },
    deserialize(serialized) {
      if (serialized?.type === "RTCCertificate") {
        try {
          return webrtc.deserializeCertificate(serialized);
        } catch {
          // Not where RTCCertificate is exposed (front end A: messageerror).
          return serialized;
        }
      }
      return (module("encodedTransform") as Any).deserializeFrame(serialized);
    },
  };
  const internal: Internal = {
    cloneHooks,
    get transformKey() {
      return (module("encodedTransform") as Any).TRANSFORM_KEY;
    },
    receiveTransform: (message, dispatch) =>
      (module("encodedTransform") as Any).receiveTransform(message, dispatch),
  };
  const api: RtciWebRtc = {
    classes: Object.freeze(named) as RtciWebRtc["classes"],
    mediaDevices: () => (module("mediaDevices") as Any).getMediaDevices(),
    webrtc: webrtc.webrtcNs,
    installed,
    deltas: DELTAS,
    wake: transport.wake,
    dispose() {
      globalThis.removeEventListener("unload", unload);
      transport.dispose();
    },
  };
  Object.defineProperty(api, INTERNAL, { value: internal });
  return api;
}

/** The postMessage hooks of an API from `load()` / `build()`, for
 * `installCloneHooks` (clone.ts): what `install()` puts on postMessage and
 * MessageEvent, for a setup that doesn't install the globals. */
export function cloneHooksOf(api: RtciWebRtc): CloneHooks {
  return ((api as Any)[INTERNAL] as Internal).cloneHooks;
}

/** Opens the library and defines the WebRTC globals (non-enumerable, as the
 * runtime's), and `Deno.webrtc` where the `Deno` object allows it. */
export async function install(
  options: InstallOptions = {},
): Promise<RtciWebRtc> {
  const api = await load(options);
  const internal = (api as Any)[INTERNAL] as Internal;
  const installed: string[] = [];
  const previous = new Map<string, PropertyDescriptor | undefined>();
  const define = (target: object, name: string, value: unknown) => {
    const before = Object.getOwnPropertyDescriptor(target, name);
    if (before !== undefined && !options.replace) return false;
    try {
      Object.defineProperty(target, name, {
        value,
        writable: true,
        enumerable: false,
        configurable: true,
      });
    } catch {
      // A frozen or non-configurable target.
      return false;
    }
    return { before };
  };
  const worker = isWorkerScope();
  for (const name of GLOBAL_NAMES) {
    const scope = GLOBAL_SOURCES[name]?.scope;
    if (scope === "window" && worker) continue;
    if (scope === "worker" && !worker) continue;
    const done = define(globalThis, name, api.classes[name]);
    if (done) {
      previous.set(name, done.before);
      installed.push(name);
    }
  }
  // navigator.mediaDevices, on the window's navigator (front end A defines
  // it on Navigator.prototype; an own accessor here, removed by dispose).
  const navigator = (globalThis as Any).navigator;
  let mediaDevicesDone: false | { before?: PropertyDescriptor } = false;
  if (!worker && navigator !== undefined && navigator !== null) {
    const before = Object.getOwnPropertyDescriptor(navigator, "mediaDevices");
    const inherited = before === undefined && "mediaDevices" in navigator;
    if ((before === undefined && !inherited) || options.replace) {
      try {
        Object.defineProperty(navigator, "mediaDevices", {
          get: () => api.mediaDevices(),
          enumerable: true,
          configurable: true,
        });
        mediaDevicesDone = { before };
        installed.push("navigator.mediaDevices");
      } catch {
        // A frozen navigator.
      }
    }
  }
  // postMessage and MessageEvent: transferable channels, serializable
  // frames and certificates (clone.ts).
  const uninstallClone = installCloneHooks(internal.cloneHooks);
  installed.push("postMessage (RTCDataChannel, frames, certificates)");
  // A worker: `rtctransform` for an RTCRtpScriptTransform's message, before
  // the app's message listeners (front end A's worker loop does this).
  let uninstallTransform = () => {};
  if (worker) {
    const g = globalThis as Any;
    if (!("onrtctransform" in g)) {
      defineEventHandler(g, "rtctransform");
      installed.push("onrtctransform");
    }
    const key = internal.transformKey;
    const onMessage = (event: Event) => {
      const data = (event as MessageEvent).data;
      if (
        data === null || typeof data !== "object" || !Object.hasOwn(data, key)
      ) return;
      if (
        internal.receiveTransform(data, (e: Event) => g.dispatchEvent(e))
      ) {
        event.stopImmediatePropagation();
      }
    };
    g.addEventListener("message", onMessage);
    uninstallTransform = () => g.removeEventListener("message", onMessage);
  }
  const deno = (globalThis as Any).Deno;
  const denoDone = deno ? define(deno, "webrtc", api.webrtc) : false;
  if (denoDone) installed.push("Deno.webrtc");
  return {
    ...api,
    installed: Object.freeze([...installed]),
    dispose() {
      api.dispose();
      uninstallClone();
      uninstallTransform();
      for (const [name, before] of previous) {
        if (before === undefined) delete (globalThis as Any)[name];
        else Object.defineProperty(globalThis, name, before);
      }
      if (denoDone) {
        if (denoDone.before === undefined) delete deno.webrtc;
        else Object.defineProperty(deno, "webrtc", denoDone.before);
      }
      if (mediaDevicesDone) {
        if (mediaDevicesDone.before === undefined) {
          delete navigator.mediaDevices;
        } else {
          Object.defineProperty(
            navigator,
            "mediaDevices",
            mediaDevicesDone.before,
          );
        }
      }
    },
  };
}
