// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// Downloads rtci-ffi v0.3.0 from its GitHub release into a directory and
// checks each file against the SHA-256 pinned in release.ts (fetch.ts).
// Nothing downloaded is run.
//
//   deno run \
//     --allow-net=github.com,release-assets.githubusercontent.com,objects.githubusercontent.com \
//     --allow-read=./rtci-ffi --allow-write=./rtci-ffi \
//     auxiliary-js/webrtc/tools/fetch_library.ts [--all | --target <triple>]... <dir>
//
// With no <dir>, RTCI_FFI_DIR (with --allow-env=RTCI_FFI_DIR). Default
// target: this machine's.

// deno-lint-ignore-file no-console

import { fetchLibrary } from "../fetch.ts";
import { RELEASE_TARGETS, RTCI_FFI_VERSION } from "../release.ts";

const USAGE =
  `usage: fetch_library.ts [--all | --target <triple>]... [<dir>]\n` +
  `targets: ${RELEASE_TARGETS.join(", ")}`;

async function main(args: string[]): Promise<number> {
  const targets: string[] = [];
  let all = false;
  let dir: string | undefined;
  for (let i = 0; i < args.length; ++i) {
    const arg = args[i];
    if (arg === "--all") {
      all = true;
    } else if (arg === "--target") {
      const value = args[++i];
      if (value === undefined) {
        console.error(USAGE);
        return 2;
      }
      targets.push(value);
    } else if (arg === "-h" || arg === "--help") {
      console.log(USAGE);
      return 0;
    } else if (arg.startsWith("-") || dir !== undefined) {
      console.error(USAGE);
      return 2;
    } else {
      dir = arg;
    }
  }
  const result = await fetchLibrary({
    dir,
    targets: all ? "all" : targets.length > 0 ? targets : undefined,
  });
  for (const name of result.present) {
    console.log(`ok (present)  ${name}`);
  }
  for (const name of result.downloaded) {
    console.log(`ok (fetched)  ${name}`);
  }
  console.log(
    `rtci-ffi v${RTCI_FFI_VERSION} verified in ${result.dir.pathname}`,
  );
  return 0;
}

if (import.meta.main) Deno.exit(await main(Deno.args));
