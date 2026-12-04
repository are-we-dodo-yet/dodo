// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// Media between two connections in this process, over the real rtci-ffi
// library (RTCI_FFI_DIR; skipped when unset) and its fake capture devices
// (the library reads DENO_FAKE_MEDIA_DEVICES itself; no --allow-env for
// it):
//
//   cd auxiliary-js/webrtc
//   export RTCI_FFI_DIR=/abs/path/rtci-ffi   # tools/fetch_library.ts
//   LIB=$RTCI_FFI_DIR/rtci_ffi.$(deno eval -p Deno.build.target).so
//   DENO_FAKE_MEDIA_DEVICES=1 deno test --unstable-ffi --allow-ffi=$LIB \
//     --allow-env=RTCI_FFI_DIR --allow-read=$RTCI_FFI_DIR \
//     --allow-net=127.0.0.1 --allow-sys=networkInterfaces --no-prompt \
//     tests/media_loopback_test.ts

import { assert, assertEquals } from "@std/assert";
import { load, type RtciWebRtc } from "../mod.ts";
import { LIBRARY_DIR, noteSkipped } from "./library_dir.ts";

// deno-lint-ignore no-explicit-any
type Any = any;

const netState =
  (await Deno.permissions.query({ name: "net", host: "127.0.0.1" })).state;

/** Offer/answer between `a` and `b` with trickled loopback candidates. */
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

/** Polls `pc.getStats()` until a report of `type` passes `ok`. */
async function statsUntil(
  pc: Any,
  type: string,
  ok: (s: Any) => boolean,
  timeoutMs: number,
): Promise<Any> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const report = await pc.getStats();
    for (const s of report.values()) {
      if (s.type === type && ok(s)) return s;
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`no ${type} stats in ${timeoutMs} ms`);
}

async function withApi(fn: (api: RtciWebRtc) => Promise<void>) {
  const api = await load({ prompt: false });
  try {
    await fn(api);
  } finally {
    api.dispose();
  }
}

Deno.test({
  name: "media loopback: a fake microphone's audio reaches the other side",
  ignore: LIBRARY_DIR === undefined || netState !== "granted",
  sanitizeOps: false,
  sanitizeResources: false,
  fn: () =>
    withApi(async (api) => {
      const devices = await api.mediaDevices().enumerateDevices();
      assert(
        devices.some((d: Any) => d.kind === "audioinput"),
        "no fake devices: run with DENO_FAKE_MEDIA_DEVICES=1",
      );
      const { RTCPeerConnection } = api.classes;
      const a: Any = new RTCPeerConnection();
      const b: Any = new RTCPeerConnection();
      try {
        const stream = await api.mediaDevices().getUserMedia({ audio: true });
        const [track] = stream.getAudioTracks();
        a.addTrack(track, stream);
        const remote = new Promise<Any>((resolve) => {
          b.ontrack = (e: Any) => resolve(e);
        });
        await negotiate(a, b);
        const event = await remote;
        assertEquals(event.track.kind, "audio");
        assertEquals(event.streams[0].id, stream.id);
        assertEquals(b.getTransceivers().length, 1);
        assertEquals(b.getTransceivers()[0].currentDirection, "recvonly");
        // Packets arrive (the receiver's stats count them) and the sender's
        // stats count what went out.
        const inbound = await statsUntil(
          b,
          "inbound-rtp",
          (s) => s.packetsReceived > 0,
          10_000,
        );
        assertEquals(inbound.kind, "audio");
        await statsUntil(a, "outbound-rtp", (s) => s.packetsSent > 0, 5_000);
        // A codec the answer kept.
        const params = a.getSenders()[0].getParameters();
        assert(params.codecs.length > 0);
      } finally {
        a.close();
        b.close();
      }
    }),
});

Deno.test({
  name:
    "media loopback: transceivers, directions and codec preferences negotiate",
  ignore: LIBRARY_DIR === undefined || netState !== "granted",
  sanitizeOps: false,
  sanitizeResources: false,
  fn: () =>
    withApi(async (api) => {
      const { RTCPeerConnection, RTCRtpReceiver } = api.classes;
      const a: Any = new RTCPeerConnection();
      const b: Any = new RTCPeerConnection();
      try {
        const audio = a.addTransceiver("audio", { direction: "sendonly" });
        a.addTransceiver("video", { direction: "recvonly" });
        const opus = RTCRtpReceiver.getCapabilities("audio").codecs.filter((
          c: Any,
        ) => c.mimeType.toLowerCase() === "audio/opus");
        audio.setCodecPreferences(opus);
        await negotiate(a, b);
        const [ra, rv] = b.getTransceivers();
        assertEquals(ra.receiver.track.kind, "audio");
        assertEquals(rv.receiver.track.kind, "video");
        assertEquals(audio.currentDirection, "sendonly");
        assert(
          a.localDescription.sdp.toLowerCase().includes("opus/48000"),
        );
        // Stopping needs no engine round trip to fail on.
        audio.stop();
      } finally {
        a.close();
        b.close();
      }
    }),
});

noteSkipped("media_loopback_test.ts");
