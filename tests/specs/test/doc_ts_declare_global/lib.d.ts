export {};

declare global {
  /**
   * ```ts
   * import { assertEquals } from "@std/assert/equals";
   * // @ts-types="./lib.d.ts"
   * import "./mod.js";
   *
   * assertEquals(myFunction(1, 2), 3);
   * ```
   */
  export function myFunction(a: number, b: number): number;
}
