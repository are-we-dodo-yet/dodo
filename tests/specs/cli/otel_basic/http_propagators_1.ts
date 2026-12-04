import { propagation } from "npm:@opentelemetry/api@1.9.0";

Deno.serve({
  onListen({ port }) {
    Deno.writeTextFileSync(`${Deno.args[0]}.tmp`, String(port));
    Deno.renameSync(`${Deno.args[0]}.tmp`, Deno.args[0]);
  },
  port: 0,
}, async () => {
  console.log("server 1");
  console.log(propagation.getActiveBaggage()?.getEntry("userId")?.value);
  await fetch(`http://localhost:${Deno.readTextFileSync(Deno.args[1])}`);
  setTimeout(() => Deno.exit(0), 1000);
  return new Response("Hello World!");
});
