#!/usr/bin/env -S deno run --check --allow-write=. --allow-read=. --lock=./tools/deno.lock.json
// Copyright 2018-2026 the Deno authors. MIT license.

const TEMPLATES_DIRECTORY = new URL("templates/", import.meta.url);

export const template = (
  name: string,
  variables: Record<string, string> = {},
): string =>
  [
    ...Object.entries(variables).map(
      ([k, v]) =>
        `export ${k}='${
          /[`$\\!]/.test(v) ? v.replace(/'/g, "'\\''") : v.replace(/"/g, '\\"')
        }'`,
    ),
    "",
    Deno.readTextFileSync(new URL(name, TEMPLATES_DIRECTORY)),
  ]
    .join("\n");
