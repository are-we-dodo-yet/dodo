// Copyright 2026 Brainwires. MIT OR Apache-2.0.

// rtci-ffi's error codes (rtci-ffi's src/error.rs) as the exceptions
// front end A throws for the same failure (the fork's `WebRtcError`
// classes), so JavaScript sees the same classes and names over either
// front end.

export const TYPE_ERROR = -1;
export const SYNTAX_ERROR = -2;
export const INVALID_ACCESS_ERROR = -3;
export const INVALID_STATE_ERROR = -4;
export const OPERATION_ERROR = -5;
export const INVALID_MODIFICATION_ERROR = -6;
export const NOT_SUPPORTED_ERROR = -7;
export const NOT_CAPABLE = -8;
export const BAD_RESOURCE = -9;
export const POISONED = -10;
export const INTERNAL = -11;

const DOM_EXCEPTION_NAMES: Record<number, string> = {
  [SYNTAX_ERROR]: "SyntaxError",
  [INVALID_ACCESS_ERROR]: "InvalidAccessError",
  [INVALID_STATE_ERROR]: "InvalidStateError",
  [OPERATION_ERROR]: "OperationError",
  [INVALID_MODIFICATION_ERROR]: "InvalidModificationError",
  [NOT_SUPPORTED_ERROR]: "NotSupportedError",
};

/** The constructors an error maps to (captured at load; tests pass fakes). */
export interface ErrorClasses {
  DOMException: typeof DOMException;
  TypeError: typeof TypeError;
  Error: typeof Error;
  /** `Deno.errors.NotCapable` (front end A's gate refusal). */
  NotCapable: new (message: string) => Error;
  /** `Deno.errors.BadResource` (front end A's resource table). */
  BadResource: new (message: string) => Error;
}

function denoError(
  name: "NotCapable" | "BadResource",
  fallback: new (message: string) => Error,
): new (message: string) => Error {
  const errors = (globalThis as { Deno?: { errors?: Record<string, unknown> } })
    .Deno?.errors;
  const ctor = errors?.[name] ??
    (name === "NotCapable" ? errors?.PermissionDenied : undefined);
  return typeof ctor === "function"
    ? ctor as new (message: string) => Error
    : fallback;
}

export function defaultErrorClasses(): ErrorClasses {
  return {
    DOMException,
    TypeError,
    Error,
    NotCapable: denoError("NotCapable", Error),
    BadResource: denoError("BadResource", TypeError),
  };
}

/** The exception for rtci-ffi error `code` with `message`. */
export function mapError(
  code: number,
  message: string,
  classes: ErrorClasses,
): Error {
  const domName = DOM_EXCEPTION_NAMES[code];
  if (domName !== undefined) return new classes.DOMException(message, domName);
  switch (code) {
    case TYPE_ERROR:
      return new classes.TypeError(message);
    case NOT_CAPABLE:
      return new classes.NotCapable(message);
    case BAD_RESOURCE:
      return new classes.BadResource(message);
    case POISONED:
      return new classes.DOMException(
        message || "the WebRTC engine failed (engine poisoned)",
        "OperationError",
      );
    case INTERNAL:
      return new classes.Error(message);
    default:
      return new classes.DOMException(
        `rtci-ffi failed with unknown error code ${code}${
          message ? `: ${message}` : ""
        }`,
        "OperationError",
      );
  }
}

const KIND_CODES: Record<string, number> = {
  TypeError: TYPE_ERROR,
  SyntaxError: SYNTAX_ERROR,
  InvalidAccessError: INVALID_ACCESS_ERROR,
  InvalidStateError: INVALID_STATE_ERROR,
  OperationError: OPERATION_ERROR,
  InvalidModificationError: INVALID_MODIFICATION_ERROR,
  NotSupportedError: NOT_SUPPORTED_ERROR,
  NotCapable: NOT_CAPABLE,
  Error: INTERNAL,
};

/** The exception for an `opdone` event's `error` (`{ kind, message }`,
 * `kind` an `rtci_host::ErrorKind::name()`). */
export function mapErrorKind(
  error: unknown,
  classes: ErrorClasses,
): Error {
  const { kind, message } = (error ?? {}) as {
    kind?: unknown;
    message?: unknown;
  };
  const text = typeof message === "string" ? message : "";
  const code = typeof kind === "string" ? KIND_CODES[kind] : undefined;
  if (code === undefined) {
    return new classes.DOMException(
      `rtci-ffi failed with unknown error kind ${String(kind)}${
        text ? `: ${text}` : ""
      }`,
      "OperationError",
    );
  }
  return mapError(code, text, classes);
}

/** A NotSupportedError for an op rtci-ffi doesn't have yet. */
export function notSupported(
  classes: ErrorClasses,
  what: string,
  step: string,
): Error {
  return new classes.DOMException(
    `${what} is not available over rtci-ffi yet (front end B, step ${step}); ` +
      "the built-in WebRTC of the Denext-Deno fork has it",
    "NotSupportedError",
  );
}
