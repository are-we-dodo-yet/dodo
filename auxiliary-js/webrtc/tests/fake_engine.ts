// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// A stand-in for rtci-ffi's `Engine` (no library): records calls, queues
// event records the test pushes, and drains them in the real batch format.

import { encodeBatch } from "../events.ts";
import type { EngineLike, WakerLike } from "../transport_ffi.ts";

export interface Pushed {
  handle: number;
  json: unknown;
  bin?: Uint8Array;
}

export class FakeEngine {
  calls: [string, ...unknown[]][] = [];
  queue: Pushed[] = [];
  answers: [number, boolean, string][] = [];
  attached = false;
  disposed = false;
  poisoned = false;
  nextHandle = 1;
  lastCode = 0;
  lastMessage = "";
  /** Overrides by method name: return values (or functions of the args). */
  results: Record<string, unknown> = {};

  fail(code: number, message: string) {
    this.lastCode = code;
    this.lastMessage = message;
    return code;
  }

  push(handle: number, json: unknown, bin?: Uint8Array) {
    this.queue.push({ handle, json, bin });
  }

  private result(name: string, args: unknown[], fallback: unknown) {
    this.calls.push([name, ...args]);
    if (!Object.hasOwn(this.results, name)) return fallback;
    const r = this.results[name];
    return typeof r === "function" ? r(...args) : r;
  }

  asEngine(): EngineLike {
    return new Proxy(this, {
      get: (target, prop, receiver) => {
        if (prop in target) return Reflect.get(target, prop, receiver);
        if (typeof prop === "symbol") return undefined;
        // Unlisted methods: recorded, return 0.
        return (...args: unknown[]) => target.result(prop, args, 0);
      },
    }) as unknown as EngineLike;
  }

  id() {
    return 7;
  }
  isPoisoned() {
    return this.poisoned;
  }
  lastError() {
    return this.lastMessage;
  }
  lastErrorCode() {
    return this.lastCode;
  }
  setWaker(pointer: unknown) {
    this.calls.push(["setWaker", pointer]);
  }
  clearWaker() {
    this.calls.push(["clearWaker"]);
  }
  drain(maxBytes: number) {
    this.calls.push(["drain", maxBytes]);
    const batch = encodeBatch(this.queue);
    this.queue = [];
    return batch;
  }
  pending() {
    return this.queue.length;
  }
  wait(_timeoutMs: number) {
    return Promise.resolve(this.queue.length);
  }
  gateAttach() {
    this.attached = true;
    return this.result("gateAttach", [], 0) as number;
  }
  gateAnswer(ticket: number, allow: boolean, state: string) {
    this.answers.push([ticket, allow, state]);
    return 0;
  }
  networkCreate(options: string) {
    return this.result(
      "networkCreate",
      [options],
      Promise.resolve('{"network":40}'),
    ) as Promise<string>;
  }
  /** No description applied yet (the factories read the four slots). */
  pcDescriptions(pc: number) {
    return this.result(
      "pcDescriptions",
      [pc],
      '{"currentLocal":null,"pendingLocal":null,"currentRemote":null,"pendingRemote":null}',
    ) as string;
  }
  pcCreate(config: string) {
    return this.result("pcCreate", [config], this.nextHandle++) as number;
  }
  [Symbol.dispose]() {
    this.disposed = true;
  }
}

export class FakeWaker implements WakerLike {
  pointer = { fake: "pointer" };
  refs = 0;
  log: string[] = [];
  onWake: ((id: number) => void) | null = null;
  ref() {
    this.refs++;
    this.log.push("ref");
  }
  unref() {
    this.refs--;
    this.log.push("unref");
  }
}

export const NO_GATE = {
  decide: () => ({ allow: false, state: "denied" }),
};
