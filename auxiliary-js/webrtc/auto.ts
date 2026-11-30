// Copyright 2026 Brainwires. MIT OR Apache-2.0.

/**
 * The shim in one line, in the main module or a worker:
 *
 * ```ts
 * import "./auxiliary-js/webrtc/auto.ts";
 * const pc = new RTCPeerConnection();
 * ```
 *
 * `install()` with its defaults: the library directory from `RTCI_FFI_DIR`
 * (run with `--allow-env=RTCI_FFI_DIR`), the globals of this global object
 * (a worker's get `RTCRtpScriptTransformer` and `onrtctransform`, the
 * window's `navigator.mediaDevices`), postMessage that carries an
 * `RTCDataChannel` and encoded frames, and the process-wide engine. A worker
 * must import it too to receive a channel or a transform, or to make
 * connections. To pass the directory in code, call `install({ dir })` from
 * mod.ts instead.
 *
 * @module
 */

import { install, type RtciWebRtc } from "./mod.ts";

/** The installed API (`webrtc.dispose()` removes it again). */
export const webrtc: RtciWebRtc = await install();
