import { fork } from "node:child_process";

export function main() {
  const child = fork("./fork_child.js");
  child.on("message", (msg) => {
    console.log("parent got:", msg.reply);
    child.kill();
    Deno.exit(0);
  });
  child.send({ ask: "ping" });
}
