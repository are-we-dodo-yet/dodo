function pkg(
  name: string,
  files: Record<string, string>,
  deps: Record<string, string> = {},
) {
  const dir = `node_modules/${name}`;
  Deno.mkdirSync(dir, { recursive: true });
  Deno.writeTextFileSync(
    `${dir}/package.json`,
    JSON.stringify({
      name,
      version: "1.0.0",
      type: "module",
      exports: "./mod.js",
      dependencies: deps,
    }),
  );
  for (const [file, content] of Object.entries(files)) {
    Deno.writeTextFileSync(`${dir}/${file}`, content);
  }
}
function cjsPkg(
  name: string,
  files: Record<string, string>,
  deps: Record<string, string> = {},
) {
  const dir = `node_modules/${name}`;
  Deno.mkdirSync(dir, { recursive: true });
  Deno.writeTextFileSync(
    `${dir}/package.json`,
    JSON.stringify({
      name,
      version: "1.0.0",
      main: "index.js",
      dependencies: deps,
    }),
  );
  for (const [file, content] of Object.entries(files)) {
    Deno.writeTextFileSync(`${dir}/${file}`, content);
  }
}
pkg("@denotest/used", {
  "mod.js":
    'import { dep } from "@denotest/dep";\nconst { sibling } = await import("../dep/sibling.js");\nexport const used = `used+${dep}+${sibling}`;\n',
}, { "@denotest/dep": "1.0.0", "@denotest/declared": "1.0.0" });
pkg("@denotest/dep", {
  "mod.js": 'export const dep = "dep";\n',
  "sibling.js": 'export const sibling = "sibling";\n',
  "extra.js": 'export const extra = "UNIMPORTED_FILE_MARKER";\n',
  "mod.d.ts": 'export declare const dep: "DECLARATION_MARKER";\n',
});
pkg("@denotest/declared", {
  "mod.js": 'export const declared = "DECLARED_ONLY_MARKER";\n',
});
cjsPkg("@denotest/cjs", {
  "index.js":
    'const { cjsDep } = require("@denotest/cjs-dep");\nmodule.exports.cjs = "cjs+" + cjsDep;\n',
}, { "@denotest/cjs-dep": "1.0.0" });
cjsPkg("@denotest/cjs-dep", {
  "index.js": 'module.exports.cjsDep = "CJS_DEP_MARKER";\n',
});
pkg("@denotest/unused", {
  "mod.js": 'export const unused = "UNUSED_PACKAGE_MARKER";\n',
});
function localPkg(
  dir: string,
  name: string,
  files: Record<string, string>,
  deps: Record<string, string> = {},
) {
  Deno.mkdirSync(dir, { recursive: true });
  Deno.writeTextFileSync(
    `${dir}/package.json`,
    JSON.stringify({
      name,
      version: "1.0.0",
      type: "module",
      exports: "./mod.js",
      dependencies: deps,
    }),
  );
  for (const [file, content] of Object.entries(files)) {
    Deno.writeTextFileSync(`${dir}/${file}`, content);
  }
}
localPkg("local/a", "@denotest/local-a", {
  "mod.js":
    'import { b } from "@denotest/local-b";\nexport const a = `a+${b}`;\n',
}, { "@denotest/local-b": "1.0.0" });
localPkg("local/b", "@denotest/local-b", {
  "mod.js": 'export const b = "b";\n',
});
Deno.mkdirSync("local/a/node_modules/@denotest", { recursive: true });
Deno.symlinkSync("../../../b", "local/a/node_modules/@denotest/local-b");
Deno.symlinkSync("../../local/a", "node_modules/@denotest/local-a");
