// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// An RTCRtpScriptTransform's worker: counts the sender's encoded frames and
// passes them on unchanged (worker_test.ts).

import { install } from "../../mod.ts";

// deno-lint-ignore no-explicit-any
type Any = any;

await install({ prompt: false });
const g = globalThis as Any;
let frames = 0;
g.onrtctransform = (event: Any) => {
  const { readable, writable, options } = event.transformer;
  readable.pipeThrough(
    new TransformStream({
      transform(frame: Any, controller) {
        frames++;
        if (frames === 5) {
          g.postMessage({
            frames,
            options,
            isFrame: frame instanceof g.RTCEncodedAudioFrame,
            bytes: frame.data.byteLength,
          });
        }
        controller.enqueue(frame);
      },
    }),
  ).pipeTo(writable);
};
g.postMessage({ ready: true });
