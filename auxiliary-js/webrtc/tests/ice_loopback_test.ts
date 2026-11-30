// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// Two standalone RTCIceTransports in this process connect over loopback,
// over the real rtci-ffi library (RTCI_FFI_DIR; skipped when unset):
//
//   cd auxiliary-js/webrtc
//   export RTCI_FFI_DIR=/abs/path/rtci-ffi   # tools/fetch_library.ts
//   LIB=$RTCI_FFI_DIR/rtci_ffi.$(deno eval -p Deno.build.target).so
//   deno test --unstable-ffi --allow-ffi=$LIB \
//     --allow-env=RTCI_FFI_DIR --allow-read=$RTCI_FFI_DIR \
//     --allow-net=127.0.0.1 --allow-sys=networkInterfaces --no-prompt \
//     tests/ice_loopback_test.ts

import { assert, assertEquals } from "@std/assert";
import { load } from "../mod.ts";
import { LIBRARY_DIR, noteSkipped } from "./library_dir.ts";

// deno-lint-ignore no-explicit-any
type Any = any;

const netState =
  (await Deno.permissions.query({ name: "net", host: "127.0.0.1" })).state;

async function until(ok: () => boolean, what: string, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  while (!ok()) {
    if (Date.now() > deadline) throw new Error(`timed out: ${what}`);
    await new Promise((r) => setTimeout(r, 25));
  }
}

Deno.test({
  name: "ice loopback: two RTCIceTransports gather, connect and stop",
  ignore: LIBRARY_DIR === undefined || netState !== "granted",
  sanitizeOps: false,
  sanitizeResources: false,
  async fn() {
    const api = await load({ prompt: false });
    const { RTCIceTransport } = api.classes;
    const a: Any = new RTCIceTransport();
    const b: Any = new RTCIceTransport();
    try {
      a.onicecandidate = (e: Any) =>
        e.candidate && b.addRemoteCandidate(e.candidate);
      b.onicecandidate = (e: Any) =>
        e.candidate && a.addRemoteCandidate(e.candidate);
      a.gather({});
      b.gather({});
      assertEquals(a.gatheringState, "gathering");
      a.start(b.getLocalParameters(), "controlling");
      b.start(a.getLocalParameters(), "controlled");
      await until(() => a.gatheringState === "complete", "gathering");
      await until(
        () => a.state === "connected" && b.state === "connected",
        "both connected",
      );
      const pair = a.getSelectedCandidatePair();
      assert(pair !== null);
      assert(
        a.getLocalCandidates().some((c: Any) =>
          c.candidate === pair.local.candidate
        ),
      );
    } finally {
      a.stop();
      b.stop();
      api.dispose();
    }
    assertEquals(a.state, "closed");
    assertEquals(a.getSelectedCandidatePair(), null);
  },
});

noteSkipped("ice_loopback_test.ts");
