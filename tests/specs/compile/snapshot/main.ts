import { greeting } from "./dep.ts";
import process from "node:process";

const table = new Map(
  Array.from({ length: 100 }, (_, i) => [i, `item-${i}`]),
);
const uuid = crypto.randomUUID();
await new Promise((resolve) => setTimeout(resolve, 1));
console.log("top level", import.meta.main);

export async function main() {
  console.log(greeting, table.get(42), JSON.stringify(Deno.args));
  console.log("argv", JSON.stringify(process.argv.slice(2)));
  console.log("fresh uuid", crypto.randomUUID() !== uuid);
  const dep = await import("./dep.ts");
  console.log("same module", dep.greeting === greeting, dep.evaluations);
  await new Promise((resolve) => setTimeout(resolve, 1));
  console.log("timer in main");
}

if (import.meta.main) {
  await main();
}
