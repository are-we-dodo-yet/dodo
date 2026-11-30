// Copyright 2026 Brainwires. MIT OR Apache-2.0.

import { assert, assertEquals, assertInstanceOf } from "@std/assert";
import {
  defaultErrorClasses,
  mapError,
  mapErrorKind,
  notSupported,
} from "../errors.ts";

const classes = defaultErrorClasses();

Deno.test("errors: every code maps to front end A's class", () => {
  const dom: [number, string][] = [
    [-2, "SyntaxError"],
    [-3, "InvalidAccessError"],
    [-4, "InvalidStateError"],
    [-5, "OperationError"],
    [-6, "InvalidModificationError"],
    [-7, "NotSupportedError"],
    [-10, "OperationError"],
  ];
  for (const [code, name] of dom) {
    const e = mapError(code, "m", classes);
    assertInstanceOf(e, DOMException);
    assertEquals((e as DOMException).name, name, `code ${code}`);
    assertEquals(e.message, "m");
  }
  const type = mapError(-1, "bad", classes);
  assertInstanceOf(type, TypeError);
  assertEquals(type.message, "bad");
  assertInstanceOf(mapError(-8, "refused", classes), Deno.errors.NotCapable);
  assertInstanceOf(
    mapError(-9, "Bad resource ID", classes),
    Deno.errors.BadResource,
  );
  const internal = mapError(-11, "oops", classes);
  assert(!(internal instanceof DOMException));
  assertEquals(internal.constructor, Error);
});

Deno.test("errors: poisoned has a default message; unknown codes say so", () => {
  assertEquals(
    mapError(-10, "", classes).message,
    "the WebRTC engine failed (engine poisoned)",
  );
  const unknown = mapError(-99, "x", classes) as DOMException;
  assertEquals(unknown.name, "OperationError");
  assert(unknown.message.includes("-99"));
});

Deno.test("errors: opdone error kinds", () => {
  assertInstanceOf(
    mapErrorKind({ kind: "NotCapable", message: "no" }, classes),
    Deno.errors.NotCapable,
  );
  const state = mapErrorKind(
    { kind: "InvalidStateError", message: "closed" },
    classes,
  ) as DOMException;
  assertEquals(state.name, "InvalidStateError");
  assertEquals(state.message, "closed");
  assertInstanceOf(
    mapErrorKind({ kind: "TypeError", message: "" }, classes),
    TypeError,
  );
  assertEquals(
    mapErrorKind({ kind: "Error", message: "e" }, classes).constructor,
    Error,
  );
  assertEquals(
    (mapErrorKind({ kind: "Nope" }, classes) as DOMException).name,
    "OperationError",
  );
  assertEquals(
    (mapErrorKind(null, classes) as DOMException).name,
    "OperationError",
  );
});

Deno.test("errors: NotSupportedError names the step", () => {
  const e = notSupported(classes, "RTCIceTransport", "B3") as DOMException;
  assertEquals(e.name, "NotSupportedError");
  assert(e.message.includes("RTCIceTransport"));
  assert(e.message.includes("B3"));
});
