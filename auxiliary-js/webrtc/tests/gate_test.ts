// Copyright 2026 Brainwires. MIT OR Apache-2.0.

import { assertEquals } from "@std/assert";
import {
  createGate,
  type GateRequest,
  netHost,
  type PermissionsLike,
  type PermissionStateName,
  probeSplitNet,
} from "../gate.ts";
import { createFfiTransport } from "../transport_ffi.ts";
import { FakeEngine, FakeWaker } from "./fake_engine.ts";

/** Permissions from a table of `name|host` -> state ("prompt" otherwise);
 * `split: false` rejects net-connect / net-listen as Dodo does. */
function fakePermissions(
  table: Record<string, PermissionStateName>,
  { split = true, onRequest = "denied" as PermissionStateName } = {},
) {
  const log: string[] = [];
  const key = (d: Record<string, unknown>) =>
    `${d.name}|${d.host ?? d.kind ?? ""}`;
  const check = (d: Record<string, unknown>) => {
    if (!split && (d.name === "net-connect" || d.name === "net-listen")) {
      throw new TypeError(
        `The provided value "${d.name}" is not a valid permission name.`,
      );
    }
  };
  const permissions: PermissionsLike = {
    querySync(d) {
      check(d);
      log.push(`query ${key(d)}`);
      return { state: table[key(d)] ?? "prompt" };
    },
    requestSync(d) {
      check(d);
      log.push(`request ${key(d)}`);
      return { state: table[key(d)] ?? onRequest };
    },
  };
  return { permissions, log };
}

function request(over: Partial<GateRequest>): GateRequest {
  return {
    type: "gaterequest",
    ticket: 1,
    kind: "sendTo",
    dir: "connect",
    proto: "udp",
    host: "127.0.0.1",
    port: 5000,
    resolvedFrom: null,
    ...over,
  };
}

Deno.test("gate: no permission is a refusal (no prompt)", () => {
  const { permissions, log } = fakePermissions({});
  const gate = createGate({ permissions, prompt: false });
  assertEquals(gate.decide(request({})), { allow: false, state: "prompt" });
  assertEquals(log.filter((l) => l.startsWith("request")), []);
});

Deno.test("gate: a prompt state is requested when prompting is on", () => {
  const { permissions, log } = fakePermissions({}, { onRequest: "granted" });
  const gate = createGate({ permissions });
  assertEquals(gate.decide(request({})).allow, true);
  assertEquals(log.at(-1), "request net-connect|127.0.0.1:5000");
});

Deno.test("gate: denied stays denied, even when prompting", () => {
  const { permissions, log } = fakePermissions({
    "net-connect|127.0.0.1:5000": "denied",
  });
  const gate = createGate({ permissions });
  assertEquals(gate.decide(request({})), { allow: false, state: "denied" });
  assertEquals(log.filter((l) => l.startsWith("request")), []);
});

Deno.test("gate: the fork's split descriptors, Dodo's net fallback", () => {
  const split = fakePermissions({ "net-listen|0.0.0.0": "granted" });
  assertEquals(probeSplitNet(split.permissions), true);
  assertEquals(
    createGate({ permissions: split.permissions }).decide(
      request({ kind: "bind", dir: "listen", host: "0.0.0.0", port: 0 }),
    ).allow,
    true,
  );
  const dodo = fakePermissions({ "net|0.0.0.0": "granted" }, { split: false });
  assertEquals(probeSplitNet(dodo.permissions), false);
  assertEquals(
    createGate({ permissions: dodo.permissions }).decide(
      request({ kind: "bind", dir: "listen", host: "0.0.0.0", port: 0 }),
    ).allow,
    true,
  );
  assertEquals(
    createGate({ permissions: dodo.permissions, prompt: false }).decide(
      request({ host: "10.0.0.1", port: 3478 }),
    ).allow,
    false,
  );
});

Deno.test("gate: IPv6 hosts are bracketed, port 0 / null leaves the port out", () => {
  assertEquals(netHost("::1", 5000), "[::1]:5000");
  assertEquals(netHost("::1", null), "[::1]");
  assertEquals(netHost("[::1]", 9), "[::1]:9");
  assertEquals(netHost("example.org", 0), "example.org");
  const { permissions } = fakePermissions({
    "net-connect|[::1]:5000": "granted",
  });
  assertEquals(
    createGate({ permissions }).decide(request({ host: "::1", port: 5000 }))
      .allow,
    true,
  );
});

Deno.test("gate: interfaces ask sys networkInterfaces", () => {
  const { permissions, log } = fakePermissions({
    "sys|networkInterfaces": "granted",
  });
  const gate = createGate({ permissions });
  assertEquals(
    gate.decide(
      request({
        kind: "interfaces",
        dir: null,
        proto: null,
        host: null,
        port: null,
      }),
    ).allow,
    true,
  );
  assertEquals(log, ["query sys|networkInterfaces"]);
});

Deno.test("gate: a resolved ICE server: IP not denied, then IP or name", () => {
  const resolved = request({
    kind: "iceServerResolved",
    host: "192.0.2.7",
    port: 3478,
    resolvedFrom: "stun.example.org",
  });
  // The name is granted.
  let p = fakePermissions({ "net-connect|stun.example.org:3478": "granted" });
  assertEquals(
    createGate({ permissions: p.permissions, prompt: false }).decide(resolved)
      .allow,
    true,
  );
  // The IP is granted.
  p = fakePermissions({ "net-connect|192.0.2.7:3478": "granted" });
  assertEquals(
    createGate({ permissions: p.permissions, prompt: false }).decide(resolved)
      .allow,
    true,
  );
  // The IP is denied: the name doesn't help.
  p = fakePermissions({
    "net-connect|192.0.2.7:3478": "denied",
    "net-connect|stun.example.org:3478": "granted",
  });
  assertEquals(
    createGate({ permissions: p.permissions }).decide(resolved).allow,
    false,
  );
  // Neither: the name is what the user is asked about.
  p = fakePermissions({}, { onRequest: "granted" });
  assertEquals(
    createGate({ permissions: p.permissions }).decide(resolved).allow,
    true,
  );
  assertEquals(p.log.at(-1), "request net-connect|stun.example.org:3478");
});

Deno.test("gate: a throwing permissions object is a refusal", () => {
  const permissions: PermissionsLike = {
    querySync() {
      throw new Error("boom");
    },
    requestSync() {
      throw new Error("boom");
    },
  };
  assertEquals(
    createGate({ permissions, splitNet: true }).decide(request({})).allow,
    false,
  );
  // A request without a host is refused.
  assertEquals(
    createGate({ permissions, splitNet: true }).decide(request({ host: null }))
      .allow,
    false,
  );
});

Deno.test("gate: the transport answers handle-0 requests, denying without permission", () => {
  const fake = new FakeEngine();
  const waker = new FakeWaker();
  const { permissions } = fakePermissions({
    "net-connect|127.0.0.1:9": "granted",
  });
  const t = createFfiTransport({
    createEngine: () => fake.asEngine(),
    createWaker: (onWake) => {
      waker.onWake = onWake;
      return waker;
    },
    gate: createGate({ permissions, prompt: false }),
  });
  t.transport.op_webrtc_pc_create({ iceServers: [] });
  // Attached before the first connection.
  assertEquals(
    fake.calls.findIndex((c) => c[0] === "gateAttach") <
      fake.calls.findIndex((c) => c[0] === "pcCreate"),
    true,
  );
  fake.push(0, request({ ticket: 11, host: "127.0.0.1", port: 9 }));
  fake.push(0, request({ ticket: 12, host: "203.0.113.5", port: 9 }));
  fake.push(
    0,
    request({
      ticket: 13,
      kind: "interfaces",
      dir: null,
      proto: null,
      host: null,
      port: null,
    }),
  );
  waker.onWake!(7);
  assertEquals(fake.answers, [
    [11, true, "granted"],
    [12, false, "prompt"],
    [13, false, "prompt"],
  ]);
  t.dispose();
});

Deno.test("gate: with no permission at all, the transport denies every request", () => {
  const fake = new FakeEngine();
  const waker = new FakeWaker();
  const { permissions } = fakePermissions({}, { onRequest: "denied" });
  const t = createFfiTransport({
    createEngine: () => fake.asEngine(),
    createWaker: (onWake) => {
      waker.onWake = onWake;
      return waker;
    },
    // Prompting on: the "user" (requestSync) says no.
    gate: createGate({ permissions }),
  });
  t.transport.op_webrtc_pc_create({});
  for (
    const kind of ["iceServer", "remoteCandidate", "sendTo", "tcpDial", "mdns"]
  ) {
    fake.push(0, request({ ticket: fake.queue.length + 1, kind }));
  }
  fake.push(
    0,
    request({
      ticket: 6,
      kind: "bind",
      dir: "listen",
      host: "0.0.0.0",
      port: 0,
    }),
  );
  waker.onWake!(7);
  assertEquals(fake.answers.length, 6);
  assertEquals(fake.answers.every(([, allow]) => allow === false), true);
  t.dispose();
});
