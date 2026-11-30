// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// A worker with connections of its own, on the process-wide engine (its own
// sink and gate): a loopback data channel (worker_test.ts).

import { install } from "../../mod.ts";

// deno-lint-ignore no-explicit-any
type Any = any;

const api = await install({ prompt: false });
const g = globalThis as Any;
const a: Any = new g.RTCPeerConnection();
const b: Any = new g.RTCPeerConnection();
a.onicecandidate = (e: Any) =>
  e.candidate && b.addIceCandidate(e.candidate).catch(() => {});
b.onicecandidate = (e: Any) =>
  e.candidate && a.addIceCandidate(e.candidate).catch(() => {});
const channel = a.createDataChannel("in-worker");
b.ondatachannel = (e: Any) => {
  e.channel.onmessage = (m: Any) => {
    g.postMessage({ got: m.data, wake: api.wake });
    a.close();
    b.close();
  };
};
channel.onopen = () => channel.send("from a worker's own connection");
await a.setLocalDescription(await a.createOffer());
await b.setRemoteDescription(a.localDescription);
await b.setLocalDescription(await b.createAnswer());
await a.setRemoteDescription(b.localDescription);
