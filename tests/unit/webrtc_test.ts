// Copyright 2018-2026 the Deno authors. MIT license.

// Dodo runtime integration tests for the `deno_webrtc` extension (`rtci-host` +
// `rtci-webidl`). These exercise the Dodo runtime boundary: lazy WebIDL global
// installation, loopback `RTCPeerConnection` / `RTCDataChannel` over `DenoNetIo`,
// `Deno.webrtc` server helpers (certificates, networks, `EncodedMediaTrack`,
// log levels), `RTCRtpScriptTransform` + `SFrameTransform` streams, fake
// `navigator.mediaDevices`, `getStats()`, and Worker channel transfer.
//
// The full W3C WebRTC 1.0 conformance suite lives alongside `rtci-webidl` in
// `rtci-dev/rtci-host` (`crates/rtci-webidl/tests/w3c/`).

import {
  assert,
  assertEquals,
  assertRejects,
  assertThrows,
} from "./test_util.ts";

function once<T extends Event = Event>(
  target: EventTarget,
  type: string,
  timeoutMs = 20_000,
): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error(`timed out waiting for '${type}'`)),
      timeoutMs,
    );
    target.addEventListener(type, (e) => {
      clearTimeout(timer);
      resolve(e as T);
    }, { once: true });
  });
}

function trickle(from: RTCPeerConnection, to: RTCPeerConnection) {
  const pending: RTCIceCandidateInit[] = [];
  let ready = false;
  from.addEventListener("icecandidate", (e) => {
    const candidate = (e as RTCPeerConnectionIceEvent).candidate;
    if (!candidate) return;
    if (ready) to.addIceCandidate(candidate);
    else pending.push(candidate.toJSON());
  });
  return () => {
    ready = true;
    for (const c of pending.splice(0)) to.addIceCandidate(c);
  };
}

async function connectPair(
  init: RTCDataChannelInit = {},
  configA?: RTCConfiguration,
  configB?: RTCConfiguration,
) {
  const a = new RTCPeerConnection(configA);
  const b = new RTCPeerConnection(configB);
  const toB = trickle(a, b);
  const toA = trickle(b, a);
  const channel = a.createDataChannel("chat", init);
  const remoteChannel = once<RTCDataChannelEvent>(b, "datachannel");
  const opened = once(channel, "open");
  await a.setLocalDescription();
  await b.setRemoteDescription(a.localDescription!);
  toB();
  await b.setLocalDescription();
  await a.setRemoteDescription(b.localDescription!);
  toA();
  const remote = (await remoteChannel).channel;
  await opened;
  if (remote.readyState !== "open") await once(remote, "open");
  return { a, b, channel, remote };
}

function collectMessages(channel: RTCDataChannel, count: number) {
  return new Promise<unknown[]>((resolve, reject) => {
    const got: unknown[] = [];
    const timer = setTimeout(
      () => reject(new Error(`got ${got.length} of ${count} messages`)),
      20_000,
    );
    channel.addEventListener("message", (e) => {
      got.push((e as MessageEvent).data);
      if (got.length === count) {
        clearTimeout(timer);
        resolve(got);
      }
    });
  });
}

Deno.test("webrtcLazyGlobalsAndDataProperties", () => {
  // WebIDL interface objects must be non-enumerable data properties (not
  // accessors) after lazy materialization.
  for (
    const name of [
      "RTCPeerConnection",
      "RTCDataChannel",
      "RTCSessionDescription",
      "RTCIceCandidate",
      "RTCCertificate",
      "RTCIceTransport",
      "RTCDtlsTransport",
      "RTCSctpTransport",
      "RTCRtpSender",
      "RTCRtpReceiver",
      "RTCRtpTransceiver",
      "RTCStatsReport",
      "MediaStream",
      "MediaStreamTrack",
      "RTCRtpScriptTransform",
      "SFrameEncryptorStream",
      "SFrameDecryptorStream",
    ]
  ) {
    const desc = Object.getOwnPropertyDescriptor(globalThis, name);
    assert(desc !== undefined, `missing global ${name}`);
    assertEquals(desc!.enumerable, false, `${name} must be non-enumerable`);
    assertEquals(
      typeof desc!.value,
      "function",
      `${name} must be a constructor`,
    );
    assertEquals(desc!.get, undefined, `${name} must be a data property`);
  }
  assert(Deno.webrtc !== undefined);
  assertEquals(typeof Deno.webrtc.createNetwork, "function");
  assertEquals(typeof Deno.webrtc.exportCertificate, "function");
  assertEquals(typeof Deno.webrtc.importCertificate, "function");
  assertEquals(typeof Deno.webrtc.setLogLevel, "function");
  assertEquals(typeof Deno.webrtc.EncodedMediaTrack, "function");
  // deno-lint-ignore no-explicit-any
  assertThrows(() => new (RTCDataChannel as any)(), TypeError);
  // deno-lint-ignore no-explicit-any
  assertThrows(() => new (RTCStatsReport as any)(), TypeError);
});

Deno.test("webrtcLoopbackDataChannelAndStats", async () => {
  const { a, b, channel, remote } = await connectPair();
  try {
    const toRemote = collectMessages(remote, 2);
    const toLocal = collectMessages(channel, 1);
    const payload = new Uint8Array([1, 2, 3, 4, 255]);
    channel.send("hello from dodo");
    channel.send(payload);
    remote.send("pong");

    const received = await toRemote;
    assertEquals(received[0], "hello from dodo");
    assert(received[1] instanceof ArrayBuffer);
    assertEquals(new Uint8Array(received[1] as ArrayBuffer), payload);
    assertEquals(await toLocal, ["pong"]);

    const stats = await a.getStats();
    assert(stats instanceof RTCStatsReport);
    let sawTransport = false;
    let sawDataChannel = false;
    for (const report of stats.values()) {
      if (report.type === "transport") sawTransport = true;
      if (report.type === "data-channel") sawDataChannel = true;
    }
    assert(sawTransport, "expected transport stats report");
    assert(sawDataChannel, "expected data-channel stats report");
  } finally {
    a.close();
    b.close();
  }
});

Deno.test("webrtcCertificatePemRoundTripAndNetwork", async () => {
  const cert = await RTCPeerConnection.generateCertificate({
    name: "ECDSA",
    namedCurve: "P-256",
  });
  assert(cert instanceof RTCCertificate);
  const pem = Deno.webrtc.exportCertificate(cert);
  assert(pem.includes("BEGIN CERTIFICATE"));
  const imported = Deno.webrtc.importCertificate(pem);
  assertEquals(imported.getFingerprints(), cert.getFingerprints());

  const net = Deno.webrtc.createNetwork({ port: 0 });
  try {
    assert(net.localAddresses.length > 0);
    const { a, b, channel, remote } = await connectPair(
      {},
      { certificates: [imported], denoNetwork: net },
    );
    try {
      const got = collectMessages(remote, 1);
      channel.send("shared-net-ok");
      assertEquals(await got, ["shared-net-ok"]);
    } finally {
      a.close();
      b.close();
    }
  } finally {
    net.close();
  }
});

Deno.test("webrtcEncodedMediaTrackAndFakeMediaDevices", async () => {
  const stream = await navigator.mediaDevices.getUserMedia({
    audio: true,
    video: true,
  });
  assertEquals(stream.getAudioTracks().length, 1);
  assertEquals(stream.getVideoTracks().length, 1);
  for (const t of stream.getTracks()) t.stop();

  const a = new RTCPeerConnection();
  const b = new RTCPeerConnection();
  const track = new Deno.webrtc.EncodedMediaTrack({
    kind: "video",
    mimeType: "video/VP8",
    label: "dodo-cam",
  });
  try {
    const toB = trickle(a, b);
    const toA = trickle(b, a);
    const trackEvt = once<RTCTrackEvent>(b, "track");
    a.addTrack(track);
    await a.setLocalDescription();
    await b.setRemoteDescription(a.localDescription!);
    toB();
    await b.setLocalDescription();
    await a.setRemoteDescription(b.localDescription!);
    toA();

    const { receiver } = await trackEvt;
    assertEquals(receiver.track.kind, "video");
    const reader = Deno.webrtc.readRtp(receiver)[Symbol.asyncIterator]();
    const frame = new Uint8Array([
      0x10,
      0x00,
      0x00,
      0x9d,
      0x01,
      0x2a,
      0x01,
      0x00,
      0x01,
      0x00,
    ]);
    // Write until at least one RTP packet arrives after DTLS/SRTP finishes.
    const sendLoop = setInterval(() => {
      try {
        track.writeFrame(frame);
      } catch {
        // Peer closing.
      }
    }, 25);
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const next = await Promise.race([
        reader.next(),
        new Promise<never>((_, reject) => {
          timer = setTimeout(
            () => reject(new Error("timed out waiting for RTP")),
            15_000,
          );
        }),
      ]);
      assert(!next.done && next.value.byteLength > 12);
    } finally {
      clearTimeout(timer);
      clearInterval(sendLoop);
      await reader.return?.();
    }
  } finally {
    track.stop();
    a.close();
    b.close();
  }
});

Deno.test("webrtcScriptTransformAndSFramePipeline", async () => {
  // SFrame streams are installed as lazy globals by rtci-webidl (04_sframe.js).
  // deno-lint-ignore no-explicit-any
  const Encryptor = (globalThis as any).SFrameEncryptorStream;
  // deno-lint-ignore no-explicit-any
  const Decryptor = (globalThis as any).SFrameDecryptorStream;
  assertEquals(typeof Encryptor, "function");
  assertEquals(typeof Decryptor, "function");
  const enc = new Encryptor({ cipherSuite: "AES_128_GCM_SHA256_128" });
  const dec = new Decryptor({ cipherSuite: "AES_128_GCM_SHA256_128" });
  const key = await crypto.subtle.importKey(
    "raw",
    new Uint8Array(16).fill(7),
    "HKDF",
    false,
    ["deriveBits", "deriveKey"],
  );
  await enc.setEncryptionKey(key, 1);
  await dec.addDecryptionKey(key, 1);
  assert(enc.readable instanceof ReadableStream);
  assert(enc.writable instanceof WritableStream);
  assert(dec.readable instanceof ReadableStream);
  assert(dec.writable instanceof WritableStream);

  const worker = new Worker(
    `data:application/javascript,${
      encodeURIComponent("self.onrtctransform = () => {};")
    }`,
    { type: "module" },
  );
  const pc = new RTCPeerConnection();
  try {
    const transform = new RTCRtpScriptTransform(worker, { tag: "dodo" });
    const transceiver = pc.addTransceiver("audio");
    transceiver.sender.transform = transform;
    assertEquals(transceiver.sender.transform, transform);
  } finally {
    pc.close();
    worker.terminate();
  }
});

Deno.test("webrtcTransferableDataChannelToWorker", async () => {
  const { a, b, channel, remote } = await connectPair();
  const workerSource = `
    self.onmessage = (e) => {
      const dc = e.data;
      dc.onmessage = (m) => {
        dc.send("echo:" + m.data);
      };
      self.postMessage("ready");
    };
  `;
  const worker = new Worker(
    `data:application/javascript,${encodeURIComponent(workerSource)}`,
    { type: "module" },
  );
  try {
    const ready = once<MessageEvent>(worker, "message");
    worker.postMessage(remote, [remote]);
    assertEquals((await ready).data, "ready");

    const reply = collectMessages(channel, 1);
    channel.send("worker-hop");
    assertEquals(await reply, ["echo:worker-hop"]);
  } finally {
    worker.terminate();
    a.close();
    b.close();
  }
});

Deno.test("webrtcLogLevelValidation", () => {
  Deno.webrtc.setLogLevel("warn");
  Deno.webrtc.setLogLevel("off");
  assertThrows(() => Deno.webrtc.setLogLevel("bogus" as never), TypeError);
});

Deno.test("webrtcClosedPeerConnectionRejectsOperations", async () => {
  const pc = new RTCPeerConnection();
  pc.close();
  await assertRejects(
    () => pc.createOffer(),
    DOMException,
  );
});
