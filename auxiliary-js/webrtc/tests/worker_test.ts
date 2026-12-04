// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// Workers over the real rtci-ffi library (RTCI_FFI_DIR; skipped when
// unset): a data channel transferred to a worker, a worker's own
// connections on the process-wide engine, and an RTCRtpScriptTransform's
// worker seeing the sender's frames (the fake microphone):
//
//   cd auxiliary-js/webrtc
//   export RTCI_FFI_DIR=/abs/path/rtci-ffi   # tools/fetch_library.ts
//   LIB=$RTCI_FFI_DIR/rtci_ffi.$(deno eval -p Deno.build.target).so
//   DENO_FAKE_MEDIA_DEVICES=1 deno test --unstable-ffi --allow-ffi=$LIB \
//     --allow-env=RTCI_FFI_DIR --allow-read=$RTCI_FFI_DIR,$PWD \
//     --allow-net=127.0.0.1 --allow-sys=networkInterfaces --no-prompt \
//     tests/worker_test.ts
//
// Workers inherit the test's permissions (the scoped --allow-ffi and
// RTCI_FFI_DIR too).

import { assert, assertEquals } from "@std/assert";
import { install, type RtciWebRtc } from "../mod.ts";
import { LIBRARY_DIR, noteSkipped } from "./library_dir.ts";

// deno-lint-ignore no-explicit-any
type Any = any;

const netState =
  (await Deno.permissions.query({ name: "net", host: "127.0.0.1" })).state;

function worker(name: string): Worker {
  return new Worker(new URL(`./fixtures/${name}`, import.meta.url), {
    type: "module",
  });
}

/** The worker's messages, in order, as they come. */
function messages(w: Worker) {
  const queue: Any[] = [];
  const waiting: ((m: Any) => void)[] = [];
  w.onmessage = (e) => {
    const next = waiting.shift();
    if (next) next(e.data);
    else queue.push(e.data);
  };
  w.onerror = (e) => {
    e.preventDefault();
    const next = waiting.shift();
    next?.({ error: e.message });
  };
  return (timeoutMs = 15_000): Promise<Any> => {
    if (queue.length > 0) return Promise.resolve(queue.shift());
    return new Promise((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error("timed out waiting for the worker")),
        timeoutMs,
      );
      waiting.push((m) => {
        clearTimeout(timer);
        resolve(m);
      });
    });
  };
}

async function negotiate(a: Any, b: Any) {
  a.onicecandidate = (e: Any) =>
    e.candidate && b.addIceCandidate(e.candidate).catch(() => {});
  b.onicecandidate = (e: Any) =>
    e.candidate && a.addIceCandidate(e.candidate).catch(() => {});
  await a.setLocalDescription(await a.createOffer());
  await b.setRemoteDescription(a.localDescription);
  await b.setLocalDescription(await b.createAnswer());
  await a.setRemoteDescription(b.localDescription);
}

async function withInstall(fn: (api: RtciWebRtc) => Promise<void>) {
  const api = await install({ prompt: false });
  try {
    await fn(api);
  } finally {
    api.dispose();
  }
}

Deno.test({
  name: "workers: a data channel transferred to a worker talks both ways",
  ignore: LIBRARY_DIR === undefined || netState !== "granted",
  sanitizeOps: false,
  sanitizeResources: false,
  fn: () =>
    withInstall(async (api) => {
      const w = worker("transfer_worker.ts");
      const next = messages(w);
      const { RTCPeerConnection } = api.classes;
      const a: Any = new RTCPeerConnection();
      const b: Any = new RTCPeerConnection();
      try {
        const ready = await next();
        assertEquals(ready.ready, true, JSON.stringify(ready));
        // A worker's globals: no window-only classes.
        assertEquals(ready.globals.RTCPeerConnection, "function");
        assertEquals(ready.globals.RTCRtpScriptTransformer, "function");
        assertEquals(ready.globals.RTCRtpScriptTransform, "undefined");
        assertEquals(ready.globals.MediaDevices, "undefined");
        const dc = a.createDataChannel("to-the-worker");
        w.postMessage({ dc }, [dc]);
        assertEquals(dc.readyState, "closed", "the original is detached");
        const received = await next();
        assertEquals(received, {
          received: true,
          label: "to-the-worker",
          readyState: "connecting",
        });
        b.ondatachannel = (e: Any) => {
          e.channel.onmessage = (m: Any) => {
            assertEquals(m.data, "hello from the worker");
            e.channel.send("hello back");
          };
        };
        await negotiate(a, b);
        assertEquals(await next(), { got: "hello back" });
      } finally {
        a.close();
        b.close();
        w.terminate();
      }
    }),
});

Deno.test({
  name: "workers: a worker's own connections run on the shared engine",
  ignore: LIBRARY_DIR === undefined || netState !== "granted",
  sanitizeOps: false,
  sanitizeResources: false,
  async fn() {
    const w = worker("loopback_worker.ts");
    const next = messages(w);
    try {
      const result = await next();
      assertEquals(result.got, "from a worker's own connection");
    } finally {
      w.terminate();
    }
  },
});

Deno.test({
  name: "workers: an RTCRtpScriptTransform's worker sees the sender's frames",
  ignore: LIBRARY_DIR === undefined || netState !== "granted",
  sanitizeOps: false,
  sanitizeResources: false,
  fn: () =>
    withInstall(async (api) => {
      const devices = await api.mediaDevices().enumerateDevices();
      assert(
        devices.some((d: Any) => d.kind === "audioinput"),
        "no fake devices: run with DENO_FAKE_MEDIA_DEVICES=1",
      );
      const w = worker("transform_worker.ts");
      const next = messages(w);
      const { RTCPeerConnection, RTCRtpScriptTransform } = api.classes;
      const a: Any = new RTCPeerConnection();
      const b: Any = new RTCPeerConnection();
      try {
        assertEquals((await next()).ready, true);
        const stream = await api.mediaDevices().getUserMedia({ audio: true });
        const sender = a.addTrack(stream.getAudioTracks()[0], stream);
        sender.transform = new RTCRtpScriptTransform(w, { side: "send" });
        const inbound = new Promise<void>((resolve) => {
          b.ontrack = () => resolve();
        });
        await negotiate(a, b);
        await inbound;
        const seen = await next(20_000);
        assertEquals(seen.frames, 5, JSON.stringify(seen));
        assertEquals(seen.options, { side: "send" });
        assertEquals(seen.isFrame, true, "a frame, not a plain object");
        assert(seen.bytes > 0);
      } finally {
        a.close();
        b.close();
        w.terminate();
      }
    }),
});

noteSkipped("worker_test.ts");
