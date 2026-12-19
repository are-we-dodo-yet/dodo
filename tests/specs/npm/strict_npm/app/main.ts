import { message } from "@denotest/strict-esm";

export function main() {
  console.log(message);
}

if (import.meta.main) {
  main();
}
