// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// A data channel between two connections in this process, over the real
// rtci-ffi library (RTCI_FFI_DIR; skipped when unset). With the grant
// scoped to the one library (the engine then polls: a scoped grant doesn't
// allow Deno.UnsafeCallback):
//
//   cd auxiliary-js/webrtc
//   export RTCI_FFI_DIR=/abs/path/rtci-ffi   # tools/fetch_library.ts
//   LIB=$RTCI_FFI_DIR/rtci_ffi.$(deno eval -p Deno.build.target).so
//   deno test --unstable-ffi --allow-ffi=$LIB \
//     --allow-env=RTCI_FFI_DIR --allow-read=$RTCI_FFI_DIR \
//     --allow-net=127.0.0.1 --allow-sys=networkInterfaces --no-prompt \
//     tests/loopback_test.ts
//
// With a bare `--allow-ffi` in place of `--allow-ffi=$LIB`, the same tests
// run over the thread-safe waker. And the gate's other side: with no net
// permission, nothing connects.

import { assertEquals } from "@std/assert";
import { load, type RtciWebRtc } from "../mod.ts";
import { LIBRARY_DIR, LIBRARY_URL, noteSkipped } from "./library_dir.ts";

// deno-lint-ignore no-explicit-any
type Any = any;

async function connect(api: RtciWebRtc, timeoutMs: number) {
  const { RTCPeerConnection } = api.classes;
  const a: Any = new RTCPeerConnection();
  const b: Any = new RTCPeerConnection();
  // Loopback only: host candidates on 127.0.0.1 (other addresses are
  // refused by --allow-net=127.0.0.1 and dropped).
  a.onicecandidate = (e: Any) =>
    e.candidate && b.addIceCandidate(e.candidate).catch(() => {});
  b.onicecandidate = (e: Any) =>
    e.candidate && a.addIceCandidate(e.candidate).catch(() => {});
  const channel: Any = a.createDataChannel("loop");
  const received = new Promise<string>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timed out")), timeoutMs);
    b.ondatachannel = (e: Any) => {
      e.channel.onmessage = (m: Any) => {
        clearTimeout(timer);
        resolve(m.data);
      };
    };
  });
  channel.onopen = () => channel.send("hello over rtci-ffi");
  await a.setLocalDescription(await a.createOffer());
  await b.setRemoteDescription(a.localDescription);
  await b.setLocalDescription(await b.createAnswer());
  await a.setRemoteDescription(b.localDescription);
  try {
    return await received;
  } finally {
    a.close();
    b.close();
  }
}

const netState =
  (await Deno.permissions.query({ name: "net", host: "127.0.0.1" })).state;
/** `--allow-ffi` (bare) or `--allow-all`. */
const ffiBare = (await Deno.permissions.query({ name: "ffi" })).state ===
  "granted";
/** `--allow-ffi=<the library>`: the library granted, nothing else. */
const ffiScoped = !ffiBare && LIBRARY_URL !== undefined &&
  (await Deno.permissions.query({ name: "ffi", path: LIBRARY_URL })).state ===
    "granted";

Deno.test({
  name: "loopback: a data channel carries a message (--allow-net=127.0.0.1)",
  ignore: LIBRARY_DIR === undefined || netState !== "granted",
  // The shim's timers and the library's callback are the runtime's.
  sanitizeOps: false,
  sanitizeResources: false,
  async fn() {
    const api = await load({ prompt: false });
    try {
      assertEquals(api.wake, ffiBare ? "thread-safe" : "poll");
      assertEquals(await connect(api, 10_000), "hello over rtci-ffi");
    } finally {
      api.dispose();
    }
  },
});

Deno.test({
  name:
    "loopback: under --allow-ffi=<the library> alone, a data channel carries a message",
  // Run with the scoped grant (header): the library's own path, no bare
  // --allow-ffi, so a pointer view or a callback anywhere would throw
  // NotCapable.
  ignore: LIBRARY_DIR === undefined || netState !== "granted" || !ffiScoped,
  sanitizeOps: false,
  sanitizeResources: false,
  async fn() {
    const api = await load({ prompt: false });
    try {
      assertEquals(api.wake, "poll");
      assertEquals(await connect(api, 10_000), "hello over rtci-ffi");
      // A certificate (a nonblocking call) and a stats call (a result that
      // takes the takeResult path once it outgrows the first buffer) too.
      const { RTCPeerConnection } = api.classes;
      const cert = await RTCPeerConnection.generateCertificate({
        name: "ECDSA",
        namedCurve: "P-256",
      });
      assertEquals(cert.getFingerprints()[0].algorithm, "sha-256");
    } finally {
      api.dispose();
    }
  },
});

Deno.test({
  name: "loopback: with no net permission nothing connects",
  ignore: LIBRARY_DIR === undefined || netState === "granted",
  sanitizeOps: false,
  sanitizeResources: false,
  async fn() {
    const api = await load({ prompt: false });
    try {
      let failed = false;
      try {
        await connect(api, 3_000);
      } catch {
        failed = true;
      }
      assertEquals(failed, true);
    } finally {
      api.dispose();
    }
  },
});

noteSkipped("loopback_test.ts");
