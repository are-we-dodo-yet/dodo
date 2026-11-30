# Vendored files

The files here are copies of the Denext-Deno fork's, made by
`tools/sync_vendor.ts`. Don't edit them by hand: change the fork, then re-sync.

| File                      | From (fork path)                     |
| ------------------------- | ------------------------------------ |
| `01_webrtc.js`            | `ext/webrtc/01_webrtc.js`            |
| `02_media_devices.js`     | `ext/webrtc/02_media_devices.js`     |
| `03_encoded_transform.js` | `ext/webrtc/03_encoded_transform.js` |
| `04_sframe.js`            | `ext/webrtc/04_sframe.js`            |
| `05_transfer.js`          | `ext/webrtc/05_transfer.js`          |
| `06_identity.js`          | `ext/webrtc/06_identity.js`          |
| `00_webidl.js`            | `ext/webidl/00_webidl.js`            |
| `00_primordials.js`       | `libs/core/00_primordials.js`        |

- Source: the Denext-Deno fork (`Brainwires/deno`), branch
  `feat/d34-webrtc-js-factory`, commit
  `26cd7de0290bd1acb25a90cec0f44a9d7a5a2b19` (`26cd7de029`).
- Licenses: each file keeps its own header (the Deno authors, MIT; webidl
  adapted from webidl-conversions, BSD-2-Clause; primordials from Node.js, MIT).
- Edits: whole-line replacements only, so line numbers match the fork (the list
  is at the top of `tools/sync_vendor.ts`): the `/// <reference>` line becomes a
  comment, and the top-level IIFE line becomes the module's default export
  (webidl takes `__bootstrap`, primordials a shadow `globalThis`).
- Formatting: the `.js` files are excluded from Dodo's dprint run
  (`.dprint.json`), since reformatting would break the line-for-line match.

## rtci-ffi's bindings (not vendored)

The generated bindings of rtci-ffi (`rtci_ffi.ts`, `rust_type.ts`) are **not**
copied here. They are loaded from the same directory as the library, as the
release publishes them, because the generated `rtci_ffi.ts` opens the library
relative to its own URL
(`new URL("./rtci_ffi.<target>.<ext>",
import.meta.url)`): vendoring it would
mean editing generated code. They are pinned instead:

- Source: https://github.com/Brainwires/rtci-ffi, release `v0.1.0` (crate
  `rtci-ffi` 0.1.0 on crates.io; `buildId()` `rtci-ffi/0.1.0`).
- `release.ts` holds the SHA-256 of `rtci_ffi.ts`, `rust_type.ts` and the five
  prebuilt libraries, copied from the release's `<file>.sha256` assets and
  `SHA256SUMS`. `library.ts` checks the three files a target needs before
  importing anything; `fetch.ts` checks each download before writing it.
- License: rtci-ffi is MIT OR Apache-2.0 (Brainwires); the files keep their own
  headers.
- Moving to a new release: update `RTCI_FFI_VERSION` and `PINNED_SHA256` in
  `release.ts` from the new release's `.sha256` assets, and check that the
  shim's `RtciFfiModule` / `engine_abi.ts` still match the generated `Engine`.

## Re-syncing

```sh
# in the fork, check out the commit to take; then, in auxiliary-js/webrtc:
deno run --allow-read --allow-write tools/sync_vendor.ts /path/to/fork
deno run --allow-read tools/sync_vendor.ts --check /path/to/fork  # CI: exits 1 when stale
```

Then update the commit above, and read the factories' contract (the header
comment of `01_webrtc.js`) for new `transport` ops or `env` members:
`transport_ffi.ts` and `env.ts` must provide every one.
