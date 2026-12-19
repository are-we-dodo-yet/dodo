import { describePoint, fail } from "./strip_util.ts";

export async function main() {
  console.log(describePoint({ x: 1, y: 2 }));
  console.log("toString hidden", !describePoint.toString().includes("label"));
  const { late } = await import("./strip_late.ts");
  console.log(late);
  try {
    fail("boom");
  } catch (e) {
    console.log((e as Error).stack!.split("\n")[1].trim());
  }
}
