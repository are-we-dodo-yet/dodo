const pkgDir = "app/node_modules/@denotest/strict-esm";
Deno.mkdirSync(pkgDir, { recursive: true });
Deno.writeTextFileSync(
  `${pkgDir}/package.json`,
  JSON.stringify({
    name: "@denotest/strict-esm",
    version: "1.0.0",
    type: "module",
    exports: { ".": "./mod.js" },
  }),
);
Deno.writeTextFileSync(
  `${pkgDir}/mod.js`,
  'import { greet } from "@denotest/linked";\n// STRICT_NPM_SOURCE_MARKER\nexport const message = greet("strict-esm");\n',
);
Deno.symlinkSync("../../../linked", "app/node_modules/@denotest/linked");
