# WebRTC for Dodo over rtci-ffi

`RTCPeerConnection`, `RTCDataChannel`, media, workers and the rest of the W3C
WebRTC API for Dodo, which has no built-in WebRTC. The shim is plain TypeScript.
It loads the published [rtci-ffi](https://github.com/Brainwires/rtci-ffi)
library (a WebRTC engine with a C ABI, built on the
[rtci](https://crates.io/crates/rtci) crate) through `Deno.dlopen`, so it needs
**no change to the runtime**: no extension, no op, nothing in `runtime/`, `cli/`
or `ext/`. The same shim runs on stock Deno 2.x and on the Denext-Deno fork.

Terms used in the code: _front end A_ is the built-in `ext/webrtc` of the
Denext-Deno fork; _front end B_ is this shim. Both drive the same W3C factories
(`vendor/`, copied from the fork), so the classes behave the same apart from the
[deltas](#differences-from-a-built-in-extension) below. The design is in
[dodo#45](https://github.com/are-we-dodo-yet/dodo/issues/45) and its plan.

## Quick start

1. Download rtci-ffi v0.1.0 for this machine into a directory. Each file is
   checked against the SHA-256 pinned in `release.ts` before it is written:

   ```sh
   cd auxiliary-js/webrtc
   deno run \
     --allow-net=github.com,release-assets.githubusercontent.com,objects.githubusercontent.com \
     --allow-read=$HOME/rtci-ffi --allow-write=$HOME/rtci-ffi \
     tools/fetch_library.ts $HOME/rtci-ffi
   ```

   Or download `rtci_ffi.<target>.<so|dylib|dll>`, `rtci_ffi.ts` and
   `rust_type.ts` from the
   [release](https://github.com/Brainwires/rtci-ffi/releases/tag/v0.1.0)
   yourself. Either way the shim checks them again at every load.

2. Import the shim, then use the W3C API:

   ```ts
   // app.ts
   import "./auxiliary-js/webrtc/auto.ts"; // the directory from RTCI_FFI_DIR

   const pc = new RTCPeerConnection();
   const channel = pc.createDataChannel("chat");
   channel.onopen = () => channel.send("hello");
   ```

   ```sh
   LIB=$HOME/rtci-ffi/rtci_ffi.x86_64-unknown-linux-gnu.so
   RTCI_FFI_DIR=$HOME/rtci-ffi deno run --unstable-ffi \
     --allow-ffi=$LIB --allow-read=$HOME/rtci-ffi --allow-env=RTCI_FFI_DIR \
     --allow-net app.ts
   ```

   To pass the directory in code, without `RTCI_FFI_DIR` and `--allow-env`:

   ```ts
   import { install } from "./auxiliary-js/webrtc/mod.ts";

   const webrtc = await install({ dir: "/home/me/rtci-ffi" });
   const pc = new RTCPeerConnection();
   // ...
   webrtc.dispose(); // closes every connection, removes the globals
   ```

`install(options)`:

- `dir`: the directory holding rtci-ffi v0.1.0's library and bindings (a path or
  a `file:` URL). Default: `RTCI_FFI_DIR`, read only when
  `--allow-env=RTCI_FFI_DIR` allows it without a prompt.
- `replace` (default `false`): replace globals that already exist (the
  Denext-Deno fork's built-in WebRTC).
- `prompt` (default `true`): ask the user when a permission is `prompt`; `false`
  allows only what is granted.
- `wake` (default `"auto"`): how the engine wakes JavaScript (below). `api.wake`
  says which ran.
- `logLevel`: the engine's log level at start.
- `engine` (default `"shared"`): the process-wide engine, shared with workers;
  `"own"` starts one for this realm alone.

`load(options)` builds the same API without touching any global
(`api.classes.RTCPeerConnection`, `api.webrtc` for `Deno.webrtc`).

## Security

- **`--allow-ffi` is full trust.** Opening a native library gives it every right
  of the process. Nothing in this shim changes that. The rest of this section is
  about not handing that trust to the wrong bytes, and about using Deno's
  permissions to choose what the library may reach on the network.
- **Scope the grant to the one file:**
  `--allow-ffi=/abs/path/rtci_ffi.<target>.<ext>`. The shim never needs a bare
  `--allow-ffi`. Every value crosses in buffers the shim owns (strings as
  length-prefixed buffers, bytes as a `Uint8Array` and its length, results into
  a `Uint8Array` the shim passes), so it never uses `Deno.UnsafePointer*` or
  `UnsafeFnPointer`. `--allow-read` of the directory is needed for the checksum
  check and the bindings' import.
- **Pinned digests and the build id.** Before anything is imported or opened,
  `rtci_ffi.<target>.<ext>`, `rtci_ffi.ts` and `rust_type.ts` are read and
  compared with the SHA-256 pinned in `release.ts` for rtci-ffi v0.1.0. One
  differing byte refuses the load (`LibraryError`). After the bindings open the
  library, `buildId()` must return `rtci-ffi/0.1.0`. The check guards against a
  corrupt, mismatched or substituted download. It can't guard against someone
  who can write the directory between the check and the `dlopen`, so keep the
  directory writable only by you. Nothing is downloaded when you import the
  shim: only `fetch.ts` / `tools/fetch_library.ts` download, and only when
  called, and they never run what they download.
- **The permission gate is cooperative, not a sandbox.** rtci-ffi asks the shim
  before every bind, connect, DNS lookup and first send to a new address, and
  the shim answers from `Deno.permissions` (Dodo's `net` descriptor; the
  Denext-Deno fork's `net-connect` / `net-listen` when the runtime has them;
  `sys` `networkInterfaces` for interface enumeration). `--allow-net=...`
  therefore limits what the engine connects to, but only because an unmodified
  library built from the published source asks first. A modified library would
  not. The pinned digests are what tie the gate to the published source.
- **Polling vs the waker.** Under a path-scoped `--allow-ffi` the engine can't
  call JavaScript back: `Deno.UnsafeCallback.threadSafe` needs a bare grant. So
  the shim polls. It makes a `nonblocking` `Engine.wait(50)` call while events
  are awaited, which returns as soon as one is queued, and runs an unref'd 50 ms
  timer when idle. Under a bare `--allow-ffi` (or `-A`), `wake: "auto"` uses the
  thread-safe callback instead, so events arrive with no polling, in exchange
  for the wider grant. `wake: "poll"` / `"thread-safe"` force one.

| Deno FFI API the shim uses                  | Permission check                               |
| ------------------------------------------- | ---------------------------------------------- |
| `Deno.dlopen(path, symbols)`                | `--allow-ffi` covering `path` (a scoped grant) |
| a symbol call (`buffer`, number, `pointer`) | none beyond the `dlopen`                       |
| a `nonblocking` symbol call (`wait`, ...)   | none beyond the `dlopen`                       |
| `Deno.UnsafeCallback.threadSafe` (waker)    | bare `--allow-ffi`: used only when granted     |
| `UnsafeCallback.ref()` / `.unref()`         | none                                           |
| `Deno.UnsafePointer*`, `UnsafeFnPointer`    | bare `--allow-ffi`: never used                 |
| `Deno.permissions.querySync/requestSync`    | none (they are how the gate answers)           |

## Differences from a built-in extension

The W3C classes are the same code as a built-in front end's, but a JavaScript
shim can't do everything the runtime can. `DELTAS` in `env.ts` lists the
differences (`api.deltas` at run time):

- **The import.** The globals exist only after `import ".../auto.ts"` (or
  `await install()`), in each realm: a worker that makes connections, or
  receives a channel or a transform, imports it too.
- **`isTrusted`** is `false` on every event the shim fires (only the runtime can
  set it).
- **`structuredClone`.** `markNotSerializable` is a no-op, so
  `structuredClone()` of an `RTCSessionDescription`, `RTCIceCandidate`,
  `RTCError`, `RTCStatsReport`, `RTCIceCandidatePair` or `RTCRtp*` object copies
  it instead of throwing a `DataCloneError`. No host-object brand the runtime
  knows: a transferred `RTCDataChannel` and a serialized frame or certificate
  work through `postMessage` once `install()` has wrapped it (`Worker`,
  `MessagePort`, a worker's global scope), in realms that installed the shim.
  `structuredClone()` (and an API from `load()` without `install()`) can't do
  that: a channel isn't transferable there, and a frame or certificate clones to
  a plain object. `install()` adds a `data` accessor to `MessageEvent.prototype`
  (its tokens are turned back on first read).
- **Early listeners.** A worker's shim takes an `RTCRtpScriptTransform`'s
  message in a `message` listener it adds at `install()`: listeners the worker
  added before it loaded the shim see that message first.
- **Message decoding.** Text messages are decoded with `TextDecoder` `ignoreBOM`
  (a leading U+FEFF is kept). Received payloads are copied once (the drain) and
  each event is JSON; a built-in extension hands the engine's buffers over
  without a copy.
- The isolated IdP worker (WebRTC Identity) needs `Worker`'s `deno.permissions`
  (`--unstable-worker-options`); without it the IdP fails with
  `idp-load-failure`, never in a worker with the app's permissions. The proxy
  runs from a `blob:` URL.
- `fetch`, `Worker`, `crypto`, timers, streams and events are the globals as
  they were at install. Primordials are captured at install too.
- The factories' timers are ordinary timers (`deno test`'s op sanitizer sees
  them).

## Files

| File               | What                                                                            |
| ------------------ | ------------------------------------------------------------------------------- |
| `mod.ts`           | `install()` / `load()`: opens the library, builds the API, defines the globals  |
| `auto.ts`          | `import ".../auto.ts"`: `install()` in one line, in the main module or a worker |
| `release.ts`       | the rtci-ffi release (v0.1.0) and the SHA-256 pinned for each of its files      |
| `library.ts`       | the library directory, the digest check before import, `buildId()` after        |
| `fetch.ts`         | `fetchLibrary({ dir, targets })`: download + verify (opt-in, never implicit)    |
| `clone.ts`         | postMessage: transferred `RTCDataChannel`s, serialized frames and certificates  |
| `engine_abi.ts`    | rtci-ffi's buffer convention under the transport's string-returning `Engine`    |
| `transport_ffi.ts` | the `transport`: the ops over `Engine`, the waker, the drain, ref/unref         |
| `events.ts`        | the drain batch format                                                          |
| `gate.ts`          | answers the engine's `gaterequest`s from `Deno.permissions`                     |
| `env.ts`           | the `env`: public globals, vendored primordials and webidl; `DELTAS`            |
| `errors.ts`        | error codes to the built-in front end's exception classes                       |
| `vendor/`          | the W3C factories from the Denext-Deno fork (`vendor/VENDORED.md`)              |
| `tools/`           | `fetch_library.ts` (download + verify), `sync_vendor.ts` (re-sync `vendor/`)    |

## What works

Data channels (B1/B2), media (B3), and workers, transferred channels and encoded
transforms (B4, below): every op but a standalone `RTCIceTransport`'s.

| Op (`op_webrtc_*`)                                                                                                                                                                                                                          | Over                                                                                                                                                                                                                     |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `pc_create`, `pc_close`, `pc_create_offer`, `pc_create_answer`, `pc_set_local_description`, `pc_descriptions`, `pc_set_ice_servers`, `pc_get_stats`, `pc_selected_pair`, `pc_ice_selected_pair`, `pc_create_data_channel`, `pc_next_events` | `Engine.pc*`, events from the drain                                                                                                                                                                                      |
| `pc_set_remote_description`, `pc_add_ice_candidate`                                                                                                                                                                                         | `Engine.pc*`: a negative result throws; an operation id returns a Promise settled by the connection's `opdone` event (InvalidStateError if the connection closes first); the shared factory doesn't await it yet (below) |
| `dc_send`, `dc_close`, `dc_id`, `dc_set_low_threshold`                                                                                                                                                                                      | `Engine.dc*`                                                                                                                                                                                                             |
| `generate_certificate`, `certificate_to_pem`, `certificate_from_pem`, `certificate_drop`                                                                                                                                                    | `Engine.*Certificate*`                                                                                                                                                                                                   |
| `capabilities`, `fake_media_devices`, `set_log_level`                                                                                                                                                                                       | `Engine.*`                                                                                                                                                                                                               |
| `network_addresses`, `network_tcp_addresses`, `network_close`                                                                                                                                                                               | `Engine.network*`                                                                                                                                                                                                        |
| `network_create`                                                                                                                                                                                                                            | NotSupportedError for now: `Engine.networkCreate` is asynchronous and the factory's `createNetwork` synchronous; the transport's `createNetwork()` is ready for a factory that awaits it                                 |
| `pc_set_negotiation_options`                                                                                                                                                                                                                | `Engine.pcSetNegotiationOptions`                                                                                                                                                                                         |
| `pc_transceivers`, `pc_add_transceiver`, `pc_attach_track`, `transceiver_set_direction`, `transceiver_stop`, `transceiver_set_codec_preferences`, `transceiver_set_header_extensions`                                                       | `Engine.pcTransceivers` / `pcAddTransceiver` / `pcAttachTrack` / `transceiver*` (arguments as JSON)                                                                                                                      |
| `sender_parameters`, `sender_set_paused`, `sender_set_streams`, `sender_set_track_codec`, `sender_send_dtmf`, `receiver_parameters`, `receiver_sources`, `receiver_muted`, `receiver_request_key_frame`                                     | `Engine.sender*` / `receiver*`; booleans come back as 1 / 0                                                                                                                                                              |
| `sender_write_rtp`, `sender_write_frame`, `sender_write_frame_at`, `sender_write_fake`                                                                                                                                                      | `Engine.senderWrite*`: the bytes and their length, no copy in JavaScript                                                                                                                                                 |
| `sender_fake_frame`                                                                                                                                                                                                                         | `Engine.senderFakeFrame` into the result buffer: `u32 jsonLen`, the `FakeFrame` JSON, its bytes (copied out as `data`)                                                                                                   |
| `receiver_read_rtp`, `receiver_read_frames`, `receiver_transform`                                                                                                                                                                           | `Engine.receiver*`; the packets and frames arrive as `rtp` / `mediaframe` / `encodedframe` events with their bytes                                                                                                       |
| `fake_media_devices` + `navigator.mediaDevices`                                                                                                                                                                                             | the fake capture devices (`DENO_FAKE_MEDIA_DEVICES=1`, read by the library); `MediaDevices`, `MediaDeviceInfo`, `InputDeviceInfo`, `OverconstrainedError` on the window's global                                         |

## What doesn't

Every op the vendored factories call is implemented (`UNSUPPORTED` is empty).
`Deno.webrtc.createNetwork()` still throws `NotSupportedError` until the shared
factory awaits it (below).

## Workers, transferred channels, encoded transforms

Workers load the shim too, with one line (`import ".../auto.ts";`, which is
`await install()`), and that also gives them `RTCPeerConnection`. A worker's
global gets `RTCRtpScriptTransformer`, `RTCTransformEvent`,
`KeyFrameRequestEvent` and `onrtctransform`; the window's
`RTCRtpScriptTransform`, `RTCRtpSFrameEncryptor` / `Decryptor` and
`navigator.mediaDevices`; both the encoded frames and the SFrame streams.

- **One engine for the process.** `install()` / `load()` take the process-wide
  engine (`Engine.shared`, option `engine: "shared"`, the default): the main
  thread and every worker run one engine thread. Each realm's handle has its own
  events, waker and permission gate (a worker answers with its own permissions)
  and reaches only the connections it made. `engine: "own"` starts a thread for
  the realm alone.
- **Transferring a data channel** (`worker.postMessage(dc, [dc])`, or over a
  `MessagePort`, or a worker's `postMessage`). The runtime transfers only types
  it knows, so `install()` wraps `postMessage` on `Worker`, `MessagePort` and
  the worker global scope. A channel in the transfer list runs the vendored
  `05_transfer.js` transfer steps (the original is detached: `readyState`
  `"closed"`) and travels as a token holding a `MessagePort` and the channel's
  data holder; the receiving realm's shim (a `data` accessor on
  `MessageEvent.prototype`) runs the receiving steps and hands the app an
  `RTCDataChannel`. As in front end A, the channel stays with its connection:
  the connection's realm forwards the channel's events over the port, and the
  received channel's `send()` / `close()` / `bufferedAmountLowThreshold` go back
  over it. The receiving realm needs no engine.
- **Encoded transforms and SFrame.**
  `sender.transform = new
  RTCRtpScriptTransform(worker, options)` posts the
  transform's port to the worker; the worker's shim takes that message in a
  `message` listener and fires `rtctransform`. Frames cross as tokens too (front
  end A's `hostObjectBrand` serializer, run by the shim), so the worker gets
  `RTCEncodedAudioFrame` / `RTCEncodedVideoFrame` objects, and so does any
  `postMessage` of a frame between realms with the shim. A sender's frames are
  the fake devices' (`sender_fake_frame`); a receiver's are its RTP put back
  together (`receiver_transform`). SFrame is the vendored `04_sframe.js` over
  them.

## The permission gate

The library asks the shim before every bind, connect, DNS lookup and first send
to a new address, as `gaterequest` events on handle 0:

1. The engine starts lazily, on the first op that needs it; `gateAttach()` comes
   before any connection exists (an unattached gate's refusal is cached for the
   connection's life).
2. The waker wakes JavaScript; the transport drains, and for each request builds
   the descriptor: `net-connect` / `net-listen` on the Denext-Deno fork (probed
   once), `net` on Dodo and stock Deno; `sys` `networkInterfaces` for
   `interfaces`; IPv6 hosts bracketed, the port left out for an ephemeral bind.
3. `Deno.permissions.querySync`; a `prompt` state is `requestSync`'d unless
   `prompt: false`. A resolved ICE server is allowed when its IP is not denied
   and the IP or its name is granted.
4. `engine.gateAnswer(ticket, allow, state)`. Anything but `granted`, and any
   exception, is a refusal. A request the shim never answers is refused by the
   engine after 10 s.

The engine waits for the answer: nothing is bound, resolved or sent to an
address before an allow, and its answers are remembered for every connection of
the engine. The shim keeps no cache of its own: `Deno.permissions` is the source
(it remembers a prompt's outcome itself, and a `revoke()` takes effect for the
next question). A late or duplicate answer (`-9`) is ignored.

ICE servers: rtci-ffi asks about a server only when a connection first uses it
(a refusal is an `icecandidateerror`), so the transport asks about each server
URL itself before `pcCreate` / `pcSetIceServers`, and throws `NotCapable` as the
built-in constructor and `setConfiguration()` do.

## Waiting on the shared factories

The vendored factories (fork `26cd7de029`) call `pc_set_remote_description`,
`pc_add_ice_candidate` and `network_create` synchronously, as front end A's ops
were. Over rtci-ffi's asynchronous gate:

- `setRemoteDescription()` / `addIceCandidate()` resolve when the engine has
  taken the call, not when its `opdone` arrives, and an `opdone` error (a
  refused candidate, `NotCapable`) doesn't reach the caller. The transport
  returns the Promise (already marked handled), so the factories need only
  `await` it: one line each in `01_webrtc.js` on the fork, then a re-sync.
- `Deno.webrtc.createNetwork()` must become asynchronous in the factory (or get
  an awaiting entry point) to use `createNetwork()`.

## Tests

Run from this directory (`auxiliary-js/webrtc`; its `deno.json` has the imports
and tasks). Dodo's `cargo test` harness doesn't run these. They test a library,
not the runtime.

```sh
deno task check   # type-check
deno task test    # no library, no network: fake engine, gate, drain, errors,
                  # loader + fetch (pinned digests), vendored factories
deno task vendor:check /path/to/denext-deno-fork   # vendor/ matches the fork
```

Over the real library, with rtci-ffi v0.1.0 in `RTCI_FFI_DIR` (each real-library
test is skipped, with a note, when it is unset):

```sh
export RTCI_FFI_DIR=$HOME/rtci-ffi
deno task fetch                 # or tools/fetch_library.ts <dir> (above)
deno task test:ffi              # loopback, ICE, media, workers
```

`test:ffi` grants `--allow-ffi=$RTCI_FFI_DIR`, which is scoped to the directory,
not bare, so the engine polls. The same tests by hand, with the grant scoped to
the one file (use `.dylib` on macOS, `.dll` on Windows):

```sh
LIB=$RTCI_FFI_DIR/rtci_ffi.$(deno eval -p Deno.build.target).so
FLAGS="--unstable-ffi --allow-env=RTCI_FFI_DIR --allow-read=$RTCI_FFI_DIR,$PWD \
  --allow-net=127.0.0.1 --allow-sys=networkInterfaces --no-prompt"
# the grant scoped to the library (polling):
deno test $FLAGS --allow-ffi=$LIB tests/loopback_test.ts tests/ice_loopback_test.ts
# a bare grant (the thread-safe waker):
deno test $FLAGS --allow-ffi tests/loopback_test.ts
# media over the fake capture devices (the library reads the variable), and
# workers (a transferred channel, a worker's own connections, a transform):
DENO_FAKE_MEDIA_DEVICES=1 deno test $FLAGS --allow-ffi=$LIB \
  tests/media_loopback_test.ts tests/worker_test.ts
# with no net permission (the "nothing connects" case):
deno test --unstable-ffi --allow-ffi=$LIB --allow-env=RTCI_FFI_DIR \
  --allow-read=$RTCI_FFI_DIR --no-prompt tests/loopback_test.ts
```

## License

The shim (every file here except `vendor/`) is written by Brainwires and
licensed MIT OR Apache-2.0, as its file headers say. The files in `vendor/` keep
their own headers (`vendor/VENDORED.md`). rtci-ffi itself is MIT OR Apache-2.0.
