// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// The shim's half of rtci-ffi's permission gate (plan 4.2): each
// `gaterequest` the engine sends on handle 0 is answered from the runtime's
// net / sys permissions with `engine.gateAnswer(ticket, allow, state)`.
//
// - Deny by default: anything but a `granted` state is a refusal, and so is
//   any exception (a descriptor the runtime rejects, a prompt that throws).
// - The descriptor: the Denext-Deno fork splits `net` into `net-connect` /
//   `net-listen`; Dodo (and stock Deno) have only `net`. Probed once.
// - `prompt`: a `prompt` state is asked of the user with `requestSync`
//   (blocking JavaScript's thread, which is safe: the engine thread never
//   waits on JavaScript) unless the option is `false`.
// - A resolved ICE server (`iceServerResolved`) is allowed when its IP is not
//   denied and either the IP or the name it was resolved from is granted,
//   as the built-in `check_net_*_resolved`.
//
// This is a cooperative gate (see the README): the library asks, and only
// an unmodified library built from the published source asks.

/** The `gaterequest` event (rtci-ffi's src/gate.rs `GateRequest`). */
export interface GateRequest {
  type: "gaterequest";
  ticket: number;
  /** `iceServer`, `iceServerResolved`, `remoteCandidate`, `sendTo`,
   * `tcpDial`, `bind`, `mdns` or `interfaces`. */
  kind: string;
  dir: "connect" | "listen" | null;
  proto: "udp" | "tcp" | "tls" | null;
  host: string | null;
  port: number | null;
  resolvedFrom: string | null;
}

export type PermissionStateName = "granted" | "denied" | "prompt";

/** The part of `Deno.permissions` the gate uses (tests pass a fake). */
export interface PermissionsLike {
  querySync(desc: Record<string, unknown>): { state: PermissionStateName };
  requestSync(desc: Record<string, unknown>): { state: PermissionStateName };
}

export interface GateOptions {
  permissions?: PermissionsLike;
  /** Ask the user about a `prompt` state (default `true`). */
  prompt?: boolean;
  /** Override the `net-connect` / `net-listen` probe (tests). */
  splitNet?: boolean;
}

export interface GateAnswer {
  allow: boolean;
  /** The permission state (the engine's error text says it). */
  state: string;
}

/** Whether the runtime knows `net-connect` (the Denext-Deno fork). */
export function probeSplitNet(permissions: PermissionsLike): boolean {
  try {
    permissions.querySync({ name: "net-connect" });
    return true;
  } catch {
    return false;
  }
}

/** `host` (an IP or name, IPv6 without brackets) and `port` as a net
 * descriptor's `host`: IPv6 bracketed, the port left out when absent or 0
 * (any port: an ephemeral bind). */
export function netHost(host: string, port: number | null): string {
  const h = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  return port === null || port === 0 ? h : `${h}:${port}`;
}

export function createGate(options: GateOptions = {}) {
  const permissions = options.permissions ??
    (Deno.permissions as unknown as PermissionsLike);
  const prompt = options.prompt !== false;
  let splitNet = options.splitNet;

  const netDescriptor = (
    dir: "connect" | "listen",
    host: string,
    port: number | null,
  ): Record<string, unknown> => {
    splitNet ??= probeSplitNet(permissions);
    const name = splitNet
      ? (dir === "listen" ? "net-listen" : "net-connect")
      : "net";
    return { name, host: netHost(host, port) };
  };

  const query = (desc: Record<string, unknown>): PermissionStateName => {
    try {
      return permissions.querySync(desc).state;
    } catch {
      return "denied";
    }
  };

  const ask = (desc: Record<string, unknown>): PermissionStateName => {
    let state = query(desc);
    if (state === "prompt" && prompt) {
      try {
        state = permissions.requestSync(desc).state;
      } catch {
        state = "denied";
      }
    }
    return state;
  };

  /** The answer to one request; never throws. */
  function decide(request: GateRequest): GateAnswer {
    try {
      if (request.kind === "interfaces") {
        const state = ask({ name: "sys", kind: "networkInterfaces" });
        return { allow: state === "granted", state };
      }
      if (
        request.host === null ||
        (request.dir !== "connect" && request.dir !== "listen")
      ) {
        return { allow: false, state: "denied" };
      }
      const desc = netDescriptor(request.dir, request.host, request.port);
      if (request.resolvedFrom !== null && request.resolvedFrom !== "") {
        // The IP must not be denied; then the IP or the name it came from.
        const ipState = query(desc);
        if (ipState === "denied") return { allow: false, state: ipState };
        if (ipState === "granted") return { allow: true, state: ipState };
        const byName = netDescriptor(
          request.dir,
          request.resolvedFrom,
          request.port,
        );
        const state = ask(byName);
        return { allow: state === "granted", state };
      }
      const state = ask(desc);
      return { allow: state === "granted", state };
    } catch {
      return { allow: false, state: "denied" };
    }
  }

  return { decide };
}

export type Gate = ReturnType<typeof createGate>;

/** Whether `event` (a handle-0 event) is a gate request. */
export function isGateRequest(
  event: Record<string, unknown> | null,
): event is Record<string, unknown> & GateRequest {
  return event !== null && event.type === "gaterequest" &&
    typeof event.ticket === "number";
}
