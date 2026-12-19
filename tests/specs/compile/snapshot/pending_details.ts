setTimeout(() => {}, 100000);
Deno.readTextFile("pending_details.ts");
import("./never_settles.ts").catch(() => {});

export function main() {}
