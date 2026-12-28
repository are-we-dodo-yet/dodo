Deno.serve({
  onListen({ port }) {
    Deno.writeTextFileSync(`${Deno.args[0]}.tmp`, String(port));
    Deno.renameSync(`${Deno.args[0]}.tmp`, Deno.args[0]);
  },
  port: 0,
}, (req) => {
  console.log("server 2");
  setTimeout(() => Deno.exit(0), 1000);
  return new Response("Hello World!");
});
