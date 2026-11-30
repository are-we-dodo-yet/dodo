// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// A worker that receives an RTCDataChannel: it says hello on it once open
// and reports what comes back (worker_test.ts).

import { install } from "../../mod.ts";

// deno-lint-ignore no-explicit-any
type Any = any;

await install({ prompt: false });
const g = globalThis as Any;
g.onmessage = (event: MessageEvent) => {
  const { dc } = event.data as { dc: Any };
  const report = (what: Record<string, unknown>) => g.postMessage(what);
  report({
    received: dc instanceof g.RTCDataChannel,
    label: dc.label,
    readyState: dc.readyState,
  });
  dc.onopen = () => dc.send("hello from the worker");
  dc.onmessage = (m: Any) => report({ got: m.data });
};
g.postMessage({
  ready: true,
  globals: {
    RTCPeerConnection: typeof g.RTCPeerConnection,
    RTCRtpScriptTransformer: typeof g.RTCRtpScriptTransformer,
    RTCRtpScriptTransform: typeof g.RTCRtpScriptTransform,
    MediaDevices: typeof g.MediaDevices,
  },
});
