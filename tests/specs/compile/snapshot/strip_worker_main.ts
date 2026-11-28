import { shared } from "./strip_shared.ts";

export async function main() {
  console.log(shared("main"));
  const worker = new Worker(
    new URL("./strip_worker.js", import.meta.url),
    { type: "module" },
  );
  const reply = await new Promise((resolve) => {
    worker.onmessage = (e) => resolve(e.data);
  });
  console.log(reply);
  worker.terminate();
}
