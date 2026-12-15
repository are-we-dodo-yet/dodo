import * as imports from "./wasm_glue.js";

const bytes = Deno.readFileSync(new URL("./add.wasm", import.meta.url));
const module = new WebAssembly.Module(bytes);
const instance = new WebAssembly.Instance(module, { "./wasm_glue.js": imports });
instance.exports.__wbindgen_start();
const later = WebAssembly.instantiate(bytes, { "./wasm_glue.js": imports });
console.log(
  "exports",
  WebAssembly.Module.exports(module).map((e) => `${e.name}:${e.kind}`).join(","),
);

export async function main() {
  const { instance: other } = await later;
  console.log(
    instance.exports.add(2, 3),
    other.exports.add(4, 5),
    imports.started(),
    typeof WebAssembly.Memory,
  );
}
