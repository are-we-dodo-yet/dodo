import { spawnSync } from "node:child_process";

const command = process.argv[2] === "exec_path" ? process.execPath : "node";
console.log("versions.node:", process.version === `v${process.versions.node}`);
for (const flag of ["--version", "-v"]) {
  const { status, stdout } = spawnSync(command, [flag], { encoding: "utf8" });
  const ok = stdout === `${process.version}\n`;
  console.log(`${flag}:`, status, ok ? "ok" : JSON.stringify(stdout));
}
