// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// SFrame (the vendored 04_sframe.js) over the shim's env, with no library:
// its streams are Web Crypto over BufferSources, so a round trip needs no
// engine (the fork's sframeStreamsRoundTrip).

import { assertEquals } from "@std/assert";
import { build } from "../mod.ts";
import { createFfiTransport } from "../transport_ffi.ts";
import { FakeEngine, FakeWaker, NO_GATE } from "./fake_engine.ts";

// deno-lint-ignore no-explicit-any
type Any = any;

function baseKey(raw: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveBits"]);
}

Deno.test({
  name: "sframe: encryptor and decryptor streams round-trip",
  sanitizeOps: false,
  async fn() {
    const fake = new FakeEngine();
    const api = build(
      createFfiTransport({
        createEngine: () => fake.asEngine(),
        createWaker: () => new FakeWaker(),
        gate: NO_GATE,
      }),
      [],
    );
    try {
      const { SFrameEncryptorStream, SFrameDecryptorStream } = api
        .classes as Any;
      const key = await baseKey(crypto.getRandomValues(new Uint8Array(16)));
      for (
        const cipherSuite of [
          "AES_128_CTR_HMAC_SHA256_80",
          "AES_128_GCM_SHA256_128",
        ]
      ) {
        const encryptor = new SFrameEncryptorStream({ cipherSuite });
        const decryptor = new SFrameDecryptorStream({ cipherSuite });
        await encryptor.setEncryptionKey(key, 300n);
        await decryptor.addDecryptionKey(key, 300);
        const writer = encryptor.writable.getWriter();
        const reader = decryptor.readable.getReader();
        encryptor.readable.pipeTo(decryptor.writable);
        const sent = Uint8Array.from({ length: 64 }, (_, i) => i);
        writer.write(sent);
        const got = await reader.read();
        assertEquals(new Uint8Array(got.value as ArrayBuffer), sent);
        await writer.close();
        await reader.cancel();
      }
      // No engine was needed.
      assertEquals(fake.calls.length, 0);
    } finally {
      api.dispose();
    }
  },
});
