# Vendored files

The files here are copies of the Denext-Deno fork's, made by
`tools/sync_vendor.ts`. Don't edit them by hand: change the fork, then re-sync.

| File                | From (fork path)              |
| ------------------- | ----------------------------- |
| `01_opfs.js`        | `ext/opfs/01_opfs.js`         |
| `00_webidl.js`      | `ext/webidl/00_webidl.js`     |
| `00_primordials.js` | `libs/core/00_primordials.js` |

- Source: the Denext-Deno fork (`Brainwires/deno`), branch `feat/opfs`, commit
  `79e11c3e129a229008b27e7ba47feef692de18b9` (`79e11c3e12`). The same commit is
  `FORK_COMMIT` in `tools/sync_vendor.ts`; `tests/vendor_test.ts` checks that
  the two agree.
- Licenses: each file keeps its own header (`01_opfs.js`: the Denext authors,
  MIT, with behaviour adapted from thalora-web-browser, Brainwires, MIT;
  `00_webidl.js`: the Deno authors, MIT, adapted from webidl-conversions,
  BSD-2-Clause; `00_primordials.js`: the Deno authors, MIT, from Node.js, MIT).
- Edits: whole-line replacements only, so line numbers match the fork (the list
  is at the top of `tools/sync_vendor.ts`): the `/// <reference>` line becomes a
  comment, and the top-level IIFE line becomes the module's default export
  (webidl takes `__bootstrap`, primordials a shadow `globalThis`).
  `00_webidl.js` and `00_primordials.js` are byte for byte the copies in
  `auxiliary-js/webrtc/vendor/` when both shims pin fork commits with the same
  versions of those files.
- Formatting: the `.js` files are excluded from Dodo's dprint run
  (`.dprint.json`), since reformatting would break the line-for-line match.

## Re-syncing

```sh
cd auxiliary-js/opfs
# 1. set FORK_COMMIT in tools/sync_vendor.ts to the commit to take
# 2. sync, from GitHub at that commit:
deno task vendor:sync
#    or from a local fork checkout that has the commit (read with
#    `git show <commit>:<path>`, never from the working tree):
deno task vendor:sync /path/to/denext-deno-fork
# 3. check (CI: exits 1 when vendor/ differs from the pinned commit):
deno task vendor:check
OPFS_FORK_DIR=/path/to/denext-deno-fork deno task vendor:check
```

Then update the commit above, and read the factory's contract (the header
comment of `01_opfs.js`) for new `fs` or `env` members: `fs.ts` and `env.ts`
must provide every one.
