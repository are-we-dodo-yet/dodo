import * as wasm from "./add.wasm";
import { started } from "./wasm_glue.js";

wasm.__wbindgen_start();

export function main() {
  console.log(wasm.add(2, 3), wasm.memory.buffer.byteLength, started());
}
